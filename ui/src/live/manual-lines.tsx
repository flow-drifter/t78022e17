import { useMemo, useState } from "react";
import { ApiError } from "@/api/errors";
import { useSettings } from "@/api/queries/core";
import { useEntities } from "@/api/queries/entities";
import { useSaveFeedFile } from "@/api/queries/lists";
import type { FeedFormat } from "@/api/schema";
import type { FeedDef, FeedStatus, SaveResult } from "@/api/types";
import { sum } from "@/features/feeds/state";
import { DEFAULT_DOWNLOAD_MIB } from "@/lib/import-file";
import { exampleRule, sourceRows, writeSource } from "@/lib/feed-source-lines";
import { escapeControl } from "@/lib/text";
import { Action, HeaderLink, Note, PanelAction, type PanelLauncher } from "../../console/primitives";
import { fmt } from "../../console/routes";
import { timestamp } from "../../console/time";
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
import { mapWriteError } from "./write-feedback";

const MIB = 1024 * 1024;
const MAX_INLINE_FILE_BYTES = 256 * 1024;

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

/** One rule of the file, or, with `line`, the rule in a comment on that line. */
export type ManualRuleTarget = { raw: string; format: FeedFormat; line?: number };
/** What the panel changes: the whole file, one rule of it, or new lines at its end. */
export type ManualEdit = { kind: "file" } | { kind: "add" } | ({ kind: "rule" } & ManualRuleTarget);

// Accepted records retain the original spelling and line number. Neither tracks file edits.
function findRuleLine(snapshot: ManualFileSnapshot | null, rule: ManualRuleTarget | null) {
  if (!rule || !snapshot?.version) return null;
  const { raw, format, line } = rule;
  const { content, commentLines } = snapshot;
  if (content.length > MAX_INLINE_FILE_BYTES || new TextEncoder().encode(content).byteLength > MAX_INLINE_FILE_BYTES) return null;
  // Core replaces invalid UTF-8 on read. Saving those replacements would alter unrelated lines.
  if (content.includes("\uFFFD")) return null;
  const parsed = sourceRows(content, format, commentLines);
  const matches = parsed.rows.filter((row) =>
    row.text === raw && (line === undefined ? !row.comment : row.comment && row.lineNo === line));
  const target = matches[0];
  if (!target || matches.length !== 1) return null;
  return {
    line: target.lineNo,
    replace(text: string) {
      return writeSource(parsed.rows.map((row) => row === target ? { ...row, text: text.trim() } : row), format, parsed);
    },
    turn(on: boolean) {
      return writeSource(parsed.rows.map((row) => row === target ? { ...row, comment: !on } : row), format, parsed);
    },
    remove() {
      return writeSource(parsed.rows.filter((row) => row !== target), format, parsed);
    },
  };
}

/** The file with lines added at its end, or `null` where saving it would alter what Core could not read. */
function withLines(content: string, text: string): string | null {
  if (content.includes("\uFFFD")) return null;
  const eol = /\r?\n/.exec(content)?.[0] ?? "\n";
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const start = content === "" || content.endsWith("\n") ? content : content + eol;
  return start + lines.map((line) => line + eol).join("");
}

/** Saves a manual feed's file against the version it was read at. */
function useManualFileSave(
  feed: FeedDef & { id: string },
  session: ReturnType<typeof useManualFileSession>,
  onSaved?: (saved: TrackedManualSave) => void,
) {
  const { notify } = useLiveSession();
  const saveFile = useSaveFeedFile();
  const broad = useBroadReview();
  const feeds = useEntities("feeds").data;
  const settingsQuery = useSettings();
  const maxMib = settingsQuery.data?.settings.feeds?.max_download_mib ?? DEFAULT_DOWNLOAD_MIB;

  async function save(content: string, reviewed: readonly unknown[], done: string) {
    if (!session.snapshot) throw new Error("Wait for the file to finish loading before saving.");
    if (new TextEncoder().encode(content).byteLength > maxMib * MIB) {
      throw new Error(`File exceeds Core's ${maxMib} MiB limit.`);
    }
    try {
      const result: SaveResult = await saveFile.mutateAsync({
        id: feed.id,
        content,
        baseVersion: session.snapshot.version,
        reviewBroad: broad.reviewOf(reviewed) === null,
      });
      session.closeSession();
      notify(done);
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

  /** A review of an ignore list names rules of other feeds. */
  const feedName = (id: string) => (id === feed.id ? feed.name : feeds?.find((f) => f.id === id)?.name) || id;
  return { save, saving: saveFile.isPending, broad, feedName, maxMib };
}

const RULE_CHANGES = {
  disable: { label: "Disable", title: "Disable this rule?", submit: "Disable rule", done: "Rule disabled" },
  enable: { label: "Enable", title: "Enable this rule?", submit: "Enable rule", done: "Rule enabled" },
  remove: { label: "Remove", title: "Remove this rule?", submit: "Remove rule", done: "Rule removed" },
};

/** Takes one rule of a manual feed out of its file, or out of use as a comment and back, beside the rule itself. */
export function RuleAction({
  change,
  feed,
  status,
  raw,
  line,
  onSaved,
}: Readonly<{
  change: keyof typeof RULE_CHANGES;
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  raw: string;
  /** Of a disabled rule. */
  line?: number;
  onSaved?: (saved: TrackedManualSave) => void;
}>) {
  const [opened, setOpened] = useState(false);
  const session = useManualFileSession(feed.id, opened, status);
  const { save, saving, broad, feedName } = useManualFileSave(feed, session, onSaved);
  const target = useMemo(
    () => findRuleLine(session.snapshot, { raw, line, format: feed.format ?? "adblock" }),
    [session.snapshot, raw, line, feed.format],
  );
  const { label, title, submit, done } = RULE_CHANGES[change];
  const blocked = !session.loaded || session.loadingOpen || Boolean(session.initialLoadError);
  const reviewed = [session.snapshot?.version, raw];
  const review = broad.reviewOf(reviewed);
  return (
    <Action
      danger={change === "remove"}
      label={label}
      title={title}
      submit={review ? `${label} anyway` : submit}
      submitDisabled={blocked || saving || !target}
      onOpenChange={(next) => {
        setOpened(next);
        if (next) session.beginOpen();
        else session.closeSession();
      }}
      apply={async () => {
        if (target) await save(change === "remove" ? target.remove() : target.turn(change === "enable"), reviewed, done);
      }}
    >
      <p>
        <code>{escapeControl(raw)}</code>
      </p>
      {change === "disable" && <p>It stays in the file as a comment. Find it again under the record type Disabled.</p>}
      <ManualFileReadNotes session={session} />
      {session.loaded && !target && <NoSingleLineNote />}
      <BroadReviewNote review={review} feedName={feedName} />
    </Action>
  );
}

function NoSingleLineNote() {
  return (
    <Note severity="warning" title="Cannot identify one source line">
      <p>
        This needs exactly one matching line in a readable source file up to {MAX_INLINE_FILE_BYTES / 1024} KiB. Use
        Edit as text instead.
      </p>
    </Note>
  );
}

function ManualFileReadNotes({ session }: Readonly<{ session: ReturnType<typeof useManualFileSession> }>) {
  return (
    <>
      {/* The field or rule that waits for it is on screen already. */}
      {(session.loadingOpen || session.fileQuery.isFetching) && !session.loaded && <output className="sr">Loading file…</output>}
      {!session.loadingOpen && session.initialLoadError && (
        <ReadErrorNote
          title="Could not load file"
          error={session.initialLoadError}
          inCard
          onRetry={session.retryLoad}
        />
      )}
    </>
  );
}

function editorLabels(feedName: string, edit: ManualEdit, isMisp: boolean) {
  if (edit.kind === "rule") return { title: "Edit rule", submit: "Save rule", caption: feedName, label: "Rule" };
  if (edit.kind === "add") return { title: "Add rules", submit: "Add rules", caption: "New rules, one per line", label: "New rules" };
  return {
    title: `Edit ${feedName}`,
    submit: "Save file",
    caption: isMisp ? "MISP warning list JSON" : "Rules",
    label: isMisp ? "MISP warning list JSON" : "Manual feed rules",
  };
}

export function ManualFileEditorPanel({
  launcher,
  edit,
  feed,
  status,
  onSaved,
}: Readonly<{
  launcher: PanelLauncher;
  edit: ManualEdit;
  feed: FeedDef & { id: string };
  status: FeedStatus | undefined;
  onSaved?: (saved: TrackedManualSave) => void;
}>) {
  const [opened, setOpened] = useState(false);
  const [draft, setDraft] = useState<string | null>(null);
  const session = useManualFileSession(feed.id, opened && !feed.provider, status);

  const isMisp = feed.format === "misp-warninglist";
  const { save, saving, broad, feedName, maxMib } = useManualFileSave(feed, session, onSaved);
  const rule = edit.kind === "rule" ? edit : null;
  const adding = edit.kind === "add";
  const labels = editorLabels(escapeControl(feed.name || feed.id), edit, isMisp);
  const target = useMemo(() => findRuleLine(session.snapshot, rule), [session.snapshot, rule]);
  const formatChanged = rule !== null && rule.format !== (feed.format ?? "adblock");
  const effectiveText = draft ?? rule?.raw ?? (adding ? "" : (session.snapshot?.content ?? ""));
  const invalidRule = rule !== null && (!effectiveText.trim() || /[\r\n]/.test(effectiveText));
  const cannotSaveRule = rule !== null && (!target || formatChanged || invalidRule || effectiveText.trim() === rule.raw);
  const nothingToAdd = adding && !effectiveText.trim();
  // Initial load failure blocks editing so an unreadable file never becomes a blank replacement;
  // background refresh failure after a snapshot is loaded keeps the draft editable against its original version.
  const reviewed = [session.snapshot?.version, edit, effectiveText];
  const review = broad.reviewOf(reviewed);
  const blocked = !session.loaded || session.loadingOpen || Boolean(session.initialLoadError);

  async function handleSave() {
    if (!session.snapshot) throw new Error("Wait for the file to finish loading before saving.");
    if (adding) {
      const content = withLines(session.snapshot.content, effectiveText);
      if (content === null) throw new Error("This file has text that Core could not read. Use Edit as text instead.");
      await save(content, reviewed, "Rules added");
    } else {
      const content = rule === null ? effectiveText : target?.replace(effectiveText);
      if (content === undefined || cannotSaveRule) throw new Error("Choose a current rule and enter one replacement line.");
      await save(content, reviewed, rule ? "Rule saved" : "Feed file saved");
    }
    setDraft(null);
  }

  return (
    <PanelAction
      label="Edit as text"
      launcher={launcher}
      title={labels.title}
      submit={review ? "Save anyway" : labels.submit}
      submitDisabled={blocked || saving || session.reloadingLatest || cannotSaveRule || nothingToAdd}
      unsaved={draft !== null}
      onOpenChange={(nextOpen) => {
        setOpened(nextOpen);
        setDraft(null);
        if (nextOpen) session.beginOpen();
        else session.closeSession();
      }}
      apply={handleSave}
    >
      <ManualFileReadNotes session={session} />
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
      {rule !== null && session.loaded && !target && <NoSingleLineNote />}
      {edit.kind === "file" && <p>Maximum size: {fmt(maxMib)} MiB. Saves check the file version to avoid overwriting concurrent edits.</p>}
      {rule === null && isMisp && (
        <Note title="MISP warning list JSON">
          <p>
            Core requires a valid MISP warninglist JSON object containing <code>type</code> and a <code>list</code>{" "}
            array of single-line strings.
          </p>
        </Note>
      )}
      {(rule === null || target || !session.loaded) && (
        <label className="field">
          <span>{labels.caption}{target && ` · Line ${target.line}`}</span>
          <textarea
            rows={rule ? 4 : 14}
            aria-busy={blocked && !session.initialLoadError}
            placeholder={adding ? exampleRule(feed.format ?? "adblock") : undefined}
            aria-label={labels.label}
            disabled={blocked}
            readOnly={saving || session.reloadingLatest}
            value={effectiveText}
            onChange={(e) => setDraft(e.target.value)}
          />
          {invalidRule && <span role="alert">Enter one nonempty rule on a single line.</span>}
        </label>
      )}
      <BroadReviewNote review={review} feedName={feedName} />
    </PanelAction>
  );
}
