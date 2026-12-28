import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { Check, Plus } from "lucide-react";
import { ApiError, errorMessage } from "@/api/errors";
import { useSettings } from "@/api/queries/core";
import { useSaveFeedFile } from "@/api/queries/lists";
import type { FeedFormat } from "@/api/schema";
import type { FeedDef, FeedStatus, SaveResult } from "@/api/types";
import { sum } from "@/features/feeds/state";
import { DEFAULT_DOWNLOAD_MIB } from "@/lib/import-file";
import { exampleRule, sourceRows, writeSource, type SourceRow } from "@/lib/feed-source-lines";
import { escapeControl } from "@/lib/text";
import { HeaderLink, Note, PanelAction, SavingFields, State, type PanelLauncher } from "../../console/primitives";
import { fmt } from "../../console/routes";
import { CursorPagination } from "../../console/table";
import { timestamp } from "../../console/time";
import { Loading } from "./loading";
import { BroadReviewNote, useBroadReview } from "./broad-review";
import {
  useManualFileSession,
  useManualSaveOutcome,
  type ManualFileSnapshot,
  type ManualSaveOutcome,
  type TrackedManualSave,
} from "./manual-file";
import { useLiveSession } from "./provider";
import { ReadErrorNote } from "./read-note";
import { RecordRow, RecordTable } from "./record-table";
import { mapWriteError } from "./write-feedback";

const LINES_PAGE = 50;

const MIB = 1024 * 1024;
const MAX_INLINE_FILE_BYTES = 256 * 1024;
const MAX_INLINE_ROWS = 500;

function runCountsLabel(outcome: ManualSaveOutcome): string {
  const run = outcome.run;
  if (!run) return "";
  const added = sum(run.added);
  const removed = sum(run.removed);
  const total = sum(run.total);
  return ` Active entries: ${fmt(total)} (+${fmt(added)} / −${fmt(removed)}).`;
}

export function ManualSaveOutcomeBanner({
  feedId,
  tracked,
  status,
  onClear,
  onInspectRun,
}: Readonly<{
  feedId: string;
  tracked: TrackedManualSave | null;
  status: FeedStatus | undefined;
  onClear: () => void;
  onInspectRun?: (runId: number) => void;
}>) {
  const outcome = useManualSaveOutcome(feedId, tracked, status, onClear);
  if (!outcome) return null;

  const dismissBtn = (
    <button type="button" className="text-link" onClick={onClear}>
      Dismiss
    </button>
  );

  if (outcome.phase === "disabled") {
    return (
      <Note title="File saved (feed disabled)" action={dismissBtn}>
        <p>The file text was saved, but this feed is disabled so active entries were not updated.</p>
      </Note>
    );
  }
  if (outcome.phase === "processing") {
    return (
      <Note title="File saved — processing rules…">
        <p>Text has been stored on Core. Waiting for Core to parse and activate the updated entries.</p>
      </Note>
    );
  }
  if (outcome.phase === "retry_scheduled") {
    return (
      <Note severity="warning" title="File saved — retry scheduled" action={dismissBtn}>
        <p>
          The file text was stored, but Core could not process it yet. Retry scheduled for{" "}
          {outcome.retryAt ? timestamp(outcome.retryAt) : "soon"}.
        </p>
      </Note>
    );
  }
  if (outcome.phase === "superseded") {
    return (
      <Note severity="warning" title="Superseded by a newer save" action={dismissBtn}>
        <p>Another write saved a newer version of this file before this save finished processing.</p>
      </Note>
    );
  }
  if (outcome.phase === "accepted") {
    return (
      <Note title="Saved file accepted" action={dismissBtn}>
        <p>Core parsed and applied your saved file.{runCountsLabel(outcome)}</p>
      </Note>
    );
  }

  const detailRun = outcome.detail?.run;
  const runId = detailRun?.id ?? outcome.run?.id ?? outcome.eventRun?.run;
  const reason = detailRun?.error ?? outcome.run?.error ?? detailRun?.gate ?? outcome.run?.gate ?? outcome.eventRun?.gate;
  const samples = detailRun?.parse?.error_samples ?? outcome.run?.parse?.error_samples ?? [];

  return (
    <Note
      severity="critical"
      title="Saved file rejected — active entries unchanged"
      action={
        <span className="row">
          {runId !== undefined && onInspectRun && (
            <HeaderLink label={`Inspect run #${runId}`} onClick={() => onInspectRun(runId)} />
          )}
          {dismissBtn}
        </span>
      }
    >
      <p>
        The file text was stored, but Core rejected the run so the previously accepted entries remain active.
        {reason ? ` Reason: ${escapeControl(reason)}.` : ""}
      </p>
      {samples.length > 0 && (
        <ul>
          {samples.slice(0, 5).map((sample) => (
            <li key={`${sample.line_no}:${sample.reason}`}>
              Line {sample.line_no}: {escapeControl(sample.reason)} (<code>{escapeControl(sample.text)}</code>)
            </li>
          ))}
        </ul>
      )}
    </Note>
  );
}

function FileChangeWarning({
  datasetReplaced,
  reloading,
  onLoadLatest,
}: Readonly<{
  datasetReplaced: boolean;
  reloading: boolean;
  onLoadLatest: () => void;
}>) {
  return (
    <Note
      severity="warning"
      title={datasetReplaced ? "Core data was replaced" : "File changed elsewhere"}
      action={
        <button type="button" className="text-link" disabled={reloading} onClick={onLoadLatest}>
          {reloading ? "Loading…" : "Load latest"}
        </button>
      }
    >
      <p>
        {datasetReplaced
          ? "Core's data was replaced by a recovery. Your draft is preserved here; load the latest file before saving."
          : "Another edit saved a newer version of this file. Saving now will be refused to protect it."}
      </p>
    </Note>
  );
}

export type ManualRuleTarget = { raw: string; format: FeedFormat };

// Accepted records retain the original spelling and line number. Neither tracks file edits.
function findRuleLine(snapshot: ManualFileSnapshot | null, rule: ManualRuleTarget | null) {
  if (!rule || !snapshot?.version) return null;
  const { raw, format } = rule;
  const { content, commentLines } = snapshot;
  if (content.length > MAX_INLINE_FILE_BYTES || new TextEncoder().encode(content).byteLength > MAX_INLINE_FILE_BYTES) return null;
  // Core replaces invalid UTF-8 on read. Saving those replacements would alter unrelated lines.
  if (content.includes("\uFFFD")) return null;
  const parsed = sourceRows(content, format, commentLines);
  const matches = parsed.rows.filter((row) => !row.comment && row.text === raw);
  const target = matches[0];
  if (!target || matches.length !== 1) return null;
  return {
    line: target.lineNo,
    replace(text: string) {
      return writeSource(parsed.rows.map((row) => row === target ? { ...row, text: text.trim() } : row), format, parsed);
    },
  };
}

function editorLabels(feedName: string, rule: ManualRuleTarget | null, isMisp: boolean) {
  if (rule !== null) return { title: "Edit rule", submit: "Save rule", caption: feedName, label: "Rule" };
  return {
    title: `Edit ${feedName}`,
    submit: "Save file",
    caption: isMisp ? "MISP warning list JSON" : "Rules",
    label: isMisp ? "MISP warning list JSON" : "Manual feed rules",
  };
}

export function ManualFileEditorPanel({
  launcher,
  rule,
  feed,
  status,
  onSaved,
}: Readonly<{
  launcher: PanelLauncher;
  rule: ManualRuleTarget | null;
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  onSaved?: (saved: TrackedManualSave) => void;
}>) {
  const { notify } = useLiveSession();
  const [opened, setOpened] = useState(false);
  const [draft, setDraft] = useState<string | null>(null);
  const saveFile = useSaveFeedFile();
  const broad = useBroadReview();
  const settingsQuery = useSettings();
  const session = useManualFileSession(feed.id, opened && !feed.provider, status);

  const isMisp = feed.format === "misp-warninglist";
  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;
  const labels = editorLabels(escapeControl(feed.name || feed.id), rule, isMisp);
  const target = useMemo(() => findRuleLine(session.snapshot, rule), [session.snapshot, rule]);
  const formatChanged = rule !== null && rule.format !== (feed.format ?? "adblock");
  const effectiveText = draft ?? rule?.raw ?? session.snapshot?.content ?? "";
  const invalidRule = rule !== null && (!effectiveText.trim() || /[\r\n]/.test(effectiveText));
  const cannotSaveRule = rule !== null && (!target || formatChanged || invalidRule || effectiveText.trim() === rule.raw);
  // Initial load failure blocks editing so an unreadable file never becomes a blank replacement;
  // background refresh failure after a snapshot is loaded keeps the draft editable against its original version.
  const reviewed = [session.snapshot?.version, rule, effectiveText];
  const review = broad.reviewOf(reviewed);
  const blocked = !session.loaded || session.loadingOpen || Boolean(session.initialLoadError);

  async function handleSave() {
    if (!session.snapshot) throw new Error("Wait for the file to finish loading before saving.");
    const content = rule === null ? effectiveText : target?.replace(effectiveText);
    if (content === undefined || cannotSaveRule) throw new Error("Choose a current rule and enter one replacement line.");
    const byteLen = new TextEncoder().encode(content).byteLength;
    if (byteLen > maxMib * MIB) {
      throw new Error(`File exceeds Core's ${maxMib} MiB limit.`);
    }
    try {
      const result: SaveResult = await saveFile.mutateAsync({
        id: feed.id,
        content,
        baseVersion: session.snapshot.version,
        reviewBroad: review === null,
      });
      session.closeSession();
      setDraft(null);
      notify("Feed file saved");
      if (result.changed && result.version && result.saved_at) {
        onSaved?.({
          version: result.version,
          savedAt: result.saved_at,
          feedEnabled: feed.enabled !== false,
        });
      }
    } catch (e) {
      broad.take(e, reviewed);
      if (e instanceof ApiError && e.status === 409) {
        session.markConflict();
      }
      throw new Error(mapWriteError(e).message, { cause: e });
    }
  }

  return (
    <PanelAction
      label="Edit file"
      launcher={launcher}
      title={labels.title}
      submit={review ? "Save anyway" : labels.submit}
      submitDisabled={blocked || saveFile.isPending || session.reloadingLatest || cannotSaveRule}
      unsaved={draft !== null}
      onOpenChange={(nextOpen) => {
        setOpened(nextOpen);
        setDraft(null);
        if (nextOpen) session.beginOpen();
        else session.closeSession();
      }}
      apply={handleSave}
    >
      {(session.loadingOpen || session.fileQuery.isFetching) && !session.loaded && <Loading layout="text">Loading file…</Loading>}
      {!session.loadingOpen && session.initialLoadError && (
        <ReadErrorNote
          title="Could not load file"
          error={session.initialLoadError}
          inCard
          onRetry={session.retryLoad}
        />
      )}
      {!session.loadingOpen && session.backgroundLoadError && (
        <ReadErrorNote
          title="Could not refresh file"
          error={session.backgroundLoadError}
          detail="Your draft is preserved and can still be saved against the loaded version."
          onRetry={session.retryLoad}
        />
      )}
      {session.externallyChanged && (
        <FileChangeWarning
          datasetReplaced={session.datasetReplaced}
          reloading={session.reloadingLatest}
          onLoadLatest={() => void session.loadLatest(() => setDraft(null))}
        />
      )}
      {formatChanged && (
        <Note severity="warning" title="Feed format changed">
          <p>Copy your changes and reopen the rule to check it against the new format.</p>
        </Note>
      )}
      {rule !== null && session.loaded && !target && (
        <Note severity="warning" title="Cannot identify one source line">
          <p>
            Editing a rule requires one exact match in a readable source file up to {MAX_INLINE_FILE_BYTES / 1024} KiB.
            Review the source in Files → Edit file.
          </p>
        </Note>
      )}
      {rule === null && <p>Maximum size: {fmt(maxMib)} MiB. Saves check the file version to avoid overwriting concurrent edits.</p>}
      {rule === null && isMisp && (
        <Note title="MISP warning list JSON">
          <p>
            Core requires a valid MISP warninglist JSON object containing <code>type</code> and a <code>list</code>{" "}
            array of single-line strings.
          </p>
        </Note>
      )}
      {(rule === null || target) && (
        <label className="field">
          <span>{labels.caption}{target && ` · Line ${target.line}`}</span>
          <textarea
            rows={target ? 4 : 14}
            aria-label={labels.label}
            disabled={blocked}
            readOnly={saveFile.isPending || session.reloadingLatest}
            value={effectiveText}
            onChange={(e) => setDraft(e.target.value)}
          />
          {invalidRule && <span role="alert">Enter one nonempty rule on a single line.</span>}
        </label>
      )}
      <BroadReviewNote review={review} feedName={() => feed.name || feed.id} />
    </PanelAction>
  );
}

function UnappliedNote({ text }: Readonly<{ text: string }>) {
  return (
    <div role="alert">
      <Note severity="warning" title="Unapplied changes">
        <p>{text}</p>
      </Note>
    </div>
  );
}

interface LineRowItemProps {
  index: number;
  row: SourceRow;
  isEditing: boolean;
  editText: string;
  editComment: boolean;
  /** Why the open line holds something up; "" when it doesn't. */
  unapplied: string;
  inputRef: RefObject<HTMLInputElement | null>;
  onStartEdit: () => void;
  onEditTextChange: (next: string) => void;
  onEditCommentChange: (next: boolean) => void;
  onApplyEdit: () => void;
  onCancelEdit: () => void;
  onToggleComment: () => void;
  onRemove: () => void;
}

function ManualLineRow({
  index,
  row,
  isEditing,
  editText,
  editComment,
  unapplied,
  inputRef,
  onStartEdit,
  onEditTextChange,
  onEditCommentChange,
  onApplyEdit,
  onCancelEdit,
  onToggleComment,
  onRemove,
}: Readonly<LineRowItemProps>) {
  const lineNumber = row.lineNo ?? index + 1;
  if (isEditing) {
    return (
      <RecordRow>
        {unapplied && <UnappliedNote text={unapplied} />}
        <input
          ref={inputRef}
          aria-label={`Line ${lineNumber} text`}
          value={editText}
          onChange={(e) => onEditTextChange(e.target.value)}
        />
        <div className="line-tools">
          <label className="setting">
            <input
              type="checkbox"
              checked={editComment}
              onChange={(e) => onEditCommentChange(e.target.checked)}
            />
            <span>Comment</span>
          </label>
          <div className="note-actions">
            <button
              type="button"
              className="action primary"
              disabled={!editText.trim()}
              onClick={onApplyEdit}
            >
              <Check size={14} /> Apply line
            </button>
            <button type="button" className="action secondary" onClick={onCancelEdit}>
              Cancel edit
            </button>
          </div>
        </div>
      </RecordRow>
    );
  }
  return (
    <RecordRow>
      {row.comment ? (
        <span className="muted">{escapeControl(`${row.marker ?? "# "}${row.text}`)}</span>
      ) : (
        <code>{escapeControl(row.text)}</code>
      )}
      <div className="line-tools">
        <State tone="muted">{row.comment ? "Comment" : "Rule"}</State>
        <button
          type="button"
          className="text-link"
          aria-label={`Edit line ${lineNumber}`}
          onClick={onStartEdit}
        >
          Edit
        </button>
        <button
          type="button"
          className="text-link"
          aria-label={row.comment ? `Uncomment line ${lineNumber}` : `Comment out line ${lineNumber}`}
          onClick={onToggleComment}
        >
          {row.comment ? "Uncomment" : "Comment"}
        </button>
        <button
          type="button"
          className="text-link danger"
          aria-label={`Remove line ${lineNumber}`}
          onClick={onRemove}
        >
          Remove
        </button>
      </div>
    </RecordRow>
  );
}

/**
 * In-place editor for line-based manual feed rules and comments (`#1321`), reusing versioned file
 * saves (`PUT /feeds/{id}/file?base_version=...`) and preserving the backing file structure via
 * `sourceRows`/`writeSource`.
 */
export function ManualLinesEditor({
  feed,
  status,
  search,
  onSaved,
  onDirtyChange,
}: Readonly<{
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  search: string;
  onSaved?: (saved: TrackedManualSave) => void;
  onDirtyChange?: (dirty: boolean) => void;
}>) {
  const { notify } = useLiveSession();
  const saveFile = useSaveFeedFile();
  const broad = useBroadReview();
  const settingsQuery = useSettings();
  const session = useManualFileSession(feed.id, true, status);
  const format: FeedFormat = feed.format ?? "adblock";

  const [editedRows, setEditedRows] = useState<SourceRow[] | null>(null);
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [wantedPage, setWantedPage] = useState(0);
  const [openedRow, setOpenedRow] = useState<SourceRow | null>(null);
  const [editText, setEditText] = useState("");
  const [editComment, setEditComment] = useState(false);
  const [newText, setNewText] = useState("");
  const [newIsComment, setNewIsComment] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [unapplied, setUnapplied] = useState<{ at: "line" | "new"; text: string } | null>(null);
  const openInput = useRef<HTMLInputElement>(null);

  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;
  const content = session.snapshot?.content ?? "";
  const byteSize = useMemo(() => new TextEncoder().encode(content).byteLength, [content]);
  const commentLines = session.snapshot?.commentLines;
  const parsed = useMemo(() => sourceRows(content, format, commentLines), [content, format, commentLines]);
  const tooLarge = byteSize > MAX_INLINE_FILE_BYTES || parsed.rows.length > MAX_INLINE_ROWS;
  const rows = editedRows ?? parsed.rows;
  const dirty = editedRows !== null;
  const openLineChanged =
    editingIndex !== null &&
    openedRow !== null &&
    (editText !== openedRow.text || editComment !== Boolean(openedRow.comment));
  // What leaving the view would lose.
  const unsaved = dirty || openLineChanged || newText.trim() !== "";

  const reviewed = [session.snapshot?.version, editedRows];
  const review = broad.reviewOf(reviewed);
  const saveLabel = review ? "Save anyway" : "Save changes";

  useEffect(() => {
    onDirtyChange?.(unsaved);
    return () => onDirtyChange?.(false);
  }, [unsaved, onDirtyChange]);

  const needle = search.trim().toLowerCase();
  const visibleEntries = useMemo(
    () =>
      rows
        .map((row, index) => ({ row, index }))
        .filter(({ row, index }) => !needle || index === editingIndex || row.text.toLowerCase().includes(needle)),
    [editingIndex, needle, rows],
  );
  const [pagedNeedle, setPagedNeedle] = useState(needle);
  if (needle !== pagedNeedle) {
    setPagedNeedle(needle);
    setWantedPage(0);
  }
  const grid = useRef<HTMLDivElement>(null);
  const pages = Math.max(1, Math.ceil(visibleEntries.length / LINES_PAGE));
  const page = Math.min(wantedPage, pages - 1);
  const pageEntries = visibleEntries.slice(page * LINES_PAGE, (page + 1) * LINES_PAGE);
  // The open line stays in reach on every page: its changes may still need applying.
  const openEntry = visibleEntries.find(({ index }) => index === editingIndex);
  const shownEntries = openEntry && !pageEntries.includes(openEntry) ? [openEntry, ...pageEntries] : pageEntries;

  /** Whether an open line has changes that aren't applied. If so, says so beside it and focuses it: a long list may have it out of view. */
  function refuseForOpenLine(): boolean {
    if (editingIndex === null || !openLineChanged) return false;
    const line = rows[editingIndex]?.lineNo ?? editingIndex + 1;
    setUnapplied({ at: "line", text: `Line ${line} has changes that aren't applied. Apply or cancel them first.` });
    openInput.current?.focus();
    return true;
  }

  function resetDraft() {
    setEditedRows(null);
    setEditingIndex(null);
    setSaveError("");
    setUnapplied(null);
  }

  function mutateRows(updater: (current: SourceRow[]) => SourceRow[]) {
    setSaveError("");
    setUnapplied(null);
    setEditedRows((prev) => updater([...(prev ?? parsed.rows)]));
  }

  function handleAddLine() {
    const trimmed = newText.trim();
    if (!trimmed) return;
    mutateRows((list) => [
      ...list,
      { text: trimmed, comment: newIsComment, tail: parsed.eol },
    ]);
    setNewText("");
    // It is the last line: show the page it is on.
    setWantedPage(rows.length);
  }

  function handleStartEdit(index: number, row: SourceRow) {
    if (refuseForOpenLine()) return;
    setEditingIndex(index);
    setOpenedRow(row);
    setEditText(row.text);
    setEditComment(Boolean(row.comment));
  }

  function handleApplyEdit() {
    if (editingIndex === null) return;
    const trimmed = editText.trim();
    if (!trimmed) return;
    mutateRows((list) =>
      list.map((row, idx) =>
        idx === editingIndex ? { ...row, text: trimmed, comment: editComment } : row,
      ),
    );
    setEditingIndex(null);
  }

  async function handleSave() {
    if (!session.snapshot || !editedRows) return;
    setSaveError("");
    if (refuseForOpenLine()) return;
    if (newText.trim()) {
      setUnapplied({ at: "new", text: "The new line hasn't been added. Add it or clear the field first." });
      return;
    }
    const serialized = writeSource(editedRows, format, parsed);
    const serializedBytes = new TextEncoder().encode(serialized).byteLength;
    if (serializedBytes > maxMib * MIB) {
      setSaveError(`File exceeds Core's ${maxMib} MiB limit.`);
      return;
    }
    try {
      const result = await saveFile.mutateAsync({
        id: feed.id,
        content: serialized,
        baseVersion: session.snapshot.version,
        reviewBroad: review === null,
      });
      session.applySavedSnapshot(serialized, result);
      resetDraft();
      notify("Feed file saved");
      if (result.changed && result.version && result.saved_at) {
        onSaved?.({
          version: result.version,
          savedAt: result.saved_at,
          feedEnabled: feed.enabled !== false,
        });
      }
    } catch (e) {
      try {
        broad.take(e, reviewed);
      } catch (error_) {
        setSaveError(errorMessage(error_));
        return;
      }
      if (e instanceof ApiError && e.status === 409) {
        session.markConflict();
      }
      setSaveError(mapWriteError(e).message);
    }
  }

  if (!session.loaded && session.fileQuery.isFetching) {
    return <Loading layout="list">Loading source lines…</Loading>;
  }
  if (session.initialLoadError) {
    return (
      <ReadErrorNote title="Could not load file" error={session.initialLoadError} inCard onRetry={session.retryLoad} />
    );
  }
  if (tooLarge) {
    return (
      <Note title="Large manual file">
        <p>
          This file has {fmt(parsed.rows.length)} nonblank lines ({fmt(byteSize)} bytes). Use <strong>Files → Edit file</strong>{" "}
          to edit the raw text or switch back to <strong>Accepted records</strong> for server-paged search.
        </p>
      </Note>
    );
  }

  return (
    <SavingFields
      className="manual-lines-editor inline-edit"
      data-unsaved={unsaved || undefined}
      saving={saveFile.isPending || session.reloadingLatest}
      onChange={() => setUnapplied(null)}
    >
      {session.backgroundLoadError && (
        <ReadErrorNote
          title="Could not refresh file"
          error={session.backgroundLoadError}
          detail="Your unsaved line edits are preserved and can still be saved against the loaded version."
          onRetry={session.retryLoad}
        />
      )}
      {session.externallyChanged && (
        <FileChangeWarning
          datasetReplaced={session.datasetReplaced}
          reloading={session.reloadingLatest}
          onLoadLatest={() => void session.loadLatest(resetDraft)}
        />
      )}
      {saveError && (
        <div role="alert">
          <Note severity="warning" title="Could not save file">
            <p>{saveError}</p>
          </Note>
        </div>
      )}
      {unapplied?.at === "new" && <UnappliedNote text={unapplied.text} />}
      <BroadReviewNote review={review} feedName={() => feed.name || feed.id} />

      <div className="record-editor">
        <input
          aria-label="New rule or comment"
          placeholder={newIsComment ? "Comment text…" : exampleRule(format)}
          value={newText}
          onChange={(e) => setNewText(e.target.value)}
        />
        <div className="line-tools">
          <label className="setting">
            <input
              type="checkbox"
              checked={newIsComment}
              onChange={(e) => setNewIsComment(e.target.checked)}
            />
            <span>Add as comment</span>
          </label>
          <button
            type="button"
            className="action secondary"
            disabled={!newText.trim()}
            onClick={handleAddLine}
          >
            <Plus size={14} /> Add line
          </button>
        </div>
        {dirty && (
          <div className="note-actions">
            <button
              type="button"
              className="action primary"
              disabled={saveFile.isPending}
              onClick={() => void handleSave()}
            >
              {saveFile.isPending ? "Saving…" : saveLabel}
            </button>
            <button type="button" className="action secondary" disabled={saveFile.isPending} onClick={resetDraft}>
              Discard changes
            </button>
          </div>
        )}
      </div>

      <div className="grid-scroll" ref={grid}>
        <RecordTable label="Manual source lines" heading="Source lines">
          {shownEntries.map(({ row, index }) => (
            <ManualLineRow
              key={index}
              index={index}
              row={row}
              isEditing={editingIndex === index}
              editText={editText}
              editComment={editComment}
              unapplied={unapplied?.at === "line" ? unapplied.text : ""}
              inputRef={openInput}
              onStartEdit={() => handleStartEdit(index, row)}
              onEditTextChange={setEditText}
              onEditCommentChange={setEditComment}
              onApplyEdit={handleApplyEdit}
              onCancelEdit={() => {
                setEditingIndex(null);
                setUnapplied(null);
              }}
              onToggleComment={() =>
                mutateRows((list) =>
                  list.map((item, idx) => (idx === index ? { ...item, comment: !item.comment } : item)),
                )
              }
              onRemove={() => {
                // The open editor follows its row: removing a row above it shifts its index.
                if (editingIndex === index) setEditingIndex(null);
                else if (editingIndex !== null && index < editingIndex) setEditingIndex(editingIndex - 1);
                mutateRows((list) => list.filter((_, idx) => idx !== index));
              }}
            />
          ))}
        </RecordTable>
        {visibleEntries.length === 0 && (
          <p className="log-empty">
            {rows.length === 0 ? "No lines yet. Add a rule or comment above." : "No matching lines."}
          </p>
        )}
      </div>
      <CursorPagination
        noun="lines"
        always
        stack={Array.from({ length: page }, () => "")}
        nextCursor={page + 1 < pages ? "next" : null}
        shown={pageEntries.length}
        pages={pages}
        onChange={(stack) => {
          setWantedPage(stack.length);
          grid.current?.scrollIntoView({ block: "start" });
        }}
      />
    </SavingFields>
  );
}
