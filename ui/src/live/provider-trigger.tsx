import { Fragment, type ReactNode } from "react";
import { Plus, Trash2 } from "lucide-react";
import type { FeedProviderDef, SqsQueueDef } from "@/api/types";
import { nextRuns } from "@/lib/cron";
import { CHECK_TRIGGER } from "@/lib/terms";
import { escapeControl } from "@/lib/text";
import { Choice, Note, type Dependency } from "../../console/primitives";
import { timestamp } from "../../console/time";
import { parseCoreDuration } from "@/lib/duration";

export type TriggerKind = "dynamic" | "cron" | "sqs";

export interface SqsMatchRow {
  id: string;
  path: string;
  is: string;
}

export interface TriggerDraft {
  kind?: TriggerKind;
  min_interval?: string;
  cron?: string;
  jitter?: string;
  queue?: string;
  backstop?: string;
  match?: SqsMatchRow[];
  resetToDefault?: boolean;
}

export const DEFAULT_MIN_INTERVAL = "2m";
export const DEFAULT_CRON = "0 * * * *";
export const DEFAULT_JITTER = "0s";
export const DEFAULT_BACKSTOP = "1h";
export const MAX_SQS_MATCH = 16;
const MAX_CRON_BYTES = 128;
const MIN_INTERVAL_SECS = 60;
const MAX_INTERVAL_SECS = 7 * 86_400;
const MAX_JITTER_SECS = 86_400;
const CRON_NEVER_RUNS = "This schedule never runs: no date matches it.";

const utcPreviewDate = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
});

let matchRowSeq = 0;

function nextMatchRowId(): string {
  matchRowSeq += 1;
  return `sqs-match-${matchRowSeq}`;
}

export interface EffectiveTriggerFields {
  kind: TriggerKind;
  min_interval: string;
  cron: string;
  jitter: string;
  queue: string;
  backstop: string;
  match: SqsMatchRow[];
}

export function savedTriggerFields(trigger: FeedProviderDef["trigger"] | undefined): EffectiveTriggerFields {
  const kind: TriggerKind = trigger?.kind ?? "dynamic";
  const min_interval = trigger?.min_interval ?? DEFAULT_MIN_INTERVAL;
  const cron = trigger?.kind === "cron" ? trigger.cron : DEFAULT_CRON;
  const jitter = trigger?.kind === "cron" ? (trigger.jitter ?? DEFAULT_JITTER) : DEFAULT_JITTER;
  const queue = trigger?.kind === "sqs" ? trigger.queue : "";
  const backstop = trigger?.kind === "sqs" ? (trigger.backstop ?? DEFAULT_BACKSTOP) : DEFAULT_BACKSTOP;
  const match: SqsMatchRow[] =
    trigger?.kind === "sqs" && Array.isArray(trigger.match)
      ? trigger.match.map((m, idx) => ({
          id: `saved-${idx}`,
          path: m.path,
          is: m.is ?? "",
        }))
      : [];
  return { kind, min_interval, cron, jitter, queue, backstop, match };
}

export function resolveTriggerDraft(
  saved: FeedProviderDef["trigger"] | undefined,
  draft: TriggerDraft | undefined,
): EffectiveTriggerFields {
  const base = savedTriggerFields(saved);
  if (!draft) return base;
  return {
    kind: draft.kind ?? base.kind,
    min_interval: draft.min_interval ?? base.min_interval,
    cron: draft.cron ?? base.cron,
    jitter: draft.jitter ?? base.jitter,
    queue: draft.queue ?? base.queue,
    backstop: draft.backstop ?? base.backstop,
    match: draft.match ?? base.match,
  };
}

function sameMatchRows(a: readonly SqsMatchRow[], b: readonly SqsMatchRow[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    const left = a[i];
    const right = b[i];
    if (!left || !right) return false;
    if (left.path.trim() !== right.path.trim() || left.is.trim() !== right.is.trim()) return false;
  }
  return true;
}

export function isTriggerDraftDirty(
  saved: FeedProviderDef["trigger"] | undefined,
  draft: TriggerDraft | undefined,
  triggerInherited = false,
): boolean {
  if (!draft) return false;
  if (draft.resetToDefault) return !triggerInherited;
  const base = savedTriggerFields(saved);
  const eff = resolveTriggerDraft(saved, draft);
  if (eff.kind !== base.kind) return true;
  if (eff.min_interval.trim() !== base.min_interval.trim()) return true;
  if (eff.kind === "cron") {
    return eff.cron.trim() !== base.cron.trim() || eff.jitter.trim() !== base.jitter.trim();
  }
  if (eff.kind === "sqs") {
    return (
      eff.queue !== base.queue ||
      eff.backstop.trim() !== base.backstop.trim() ||
      !sameMatchRows(eff.match, base.match)
    );
  }
  return false;
}

export function buildProviderTrigger(
  saved: FeedProviderDef["trigger"] | undefined,
  draft: TriggerDraft | undefined,
): FeedProviderDef["trigger"] {
  const eff = resolveTriggerDraft(saved, draft);
  const minInterval = eff.min_interval.trim() || DEFAULT_MIN_INTERVAL;
  if (eff.kind === "cron") {
    return {
      kind: "cron",
      cron: eff.cron.trim(),
      jitter: eff.jitter.trim() || DEFAULT_JITTER,
      min_interval: minInterval,
    };
  }
  if (eff.kind === "sqs") {
    const match = eff.match
      .map((row) => ({
        path: row.path.trim(),
        ...(row.is.trim() ? { is: row.is.trim() } : {}),
      }))
      .filter((row) => row.path.length > 0);
    return {
      kind: "sqs",
      queue: eff.queue,
      ...(match.length > 0 ? { match } : {}),
      backstop: eff.backstop.trim() || DEFAULT_BACKSTOP,
      min_interval: minInterval,
    };
  }
  return {
    kind: "dynamic",
    min_interval: minInterval,
  };
}

function validateCronExpression(expr: string): string | null {
  if (!expr) return "Enter a five-field UTC cron expression (e.g. 0 * * * *).";
  if (new TextEncoder().encode(expr).length > MAX_CRON_BYTES) {
    return `Cron expression is over ${MAX_CRON_BYTES} bytes.`;
  }
  // Core reads more forms than the preview does, so one without a preview is core's to judge.
  return nextRuns(expr, 1)?.length === 0 ? CRON_NEVER_RUNS : null;
}

function validateCronFields(eff: EffectiveTriggerFields, errors: Record<string, string>) {
  const cronErr = validateCronExpression(eff.cron.trim());
  if (cronErr) errors["trigger.cron"] = cronErr;
  const jitterSecs = parseCoreDuration(eff.jitter);
  if (jitterSecs === null || jitterSecs < 0 || jitterSecs > MAX_JITTER_SECS) {
    errors["trigger.jitter"] = "Jitter must be 0s–1d (e.g. 0s, 5m, 1h).";
  }
}

function validateSqsFields(
  eff: EffectiveTriggerFields,
  requireQueue: boolean,
  errors: Record<string, string>,
) {
  if (requireQueue && !eff.queue.trim()) {
    errors["trigger.queue"] = "Select an SQS queue.";
  }
  const backstopSecs = parseCoreDuration(eff.backstop);
  if (backstopSecs === null || backstopSecs < MIN_INTERVAL_SECS || backstopSecs > MAX_INTERVAL_SECS) {
    errors["trigger.backstop"] = "Backstop interval must be 1m–7d (e.g. 1h, 6h, 1d).";
  }
  if (eff.match.length > MAX_SQS_MATCH) {
    errors["trigger.match"] = `At most ${MAX_SQS_MATCH} message conditions are allowed.`;
  }
  eff.match.forEach((row, idx) => {
    if (!row.path.trim()) {
      errors[`trigger.match[${idx}]`] = "Enter a JSONPath expression (e.g. $.list).";
    }
  });
}

export function validateTriggerDraft(
  saved: FeedProviderDef["trigger"] | undefined,
  draft: TriggerDraft | undefined,
  opts?: { requireQueue?: boolean },
): Record<string, string> {
  if (draft?.resetToDefault) return {};
  const eff = resolveTriggerDraft(saved, draft);
  const errors: Record<string, string> = {};

  // Core allows 0s–7d for SQS triggers on modules that opt into `receives_sqs_messages()` and
  // 1m–7d for all other triggers; avoid duplicating module-capability rules client-side and let
  // Core return its field error when a non-SQS-message module rejects values under 1m.
  const allowZeroSqsMin = eff.kind === "sqs";
  const minSecs = parseCoreDuration(eff.min_interval);
  const minLower = allowZeroSqsMin ? 0 : MIN_INTERVAL_SECS;
  if (minSecs === null || minSecs < minLower || minSecs > MAX_INTERVAL_SECS) {
    errors["trigger.min_interval"] = allowZeroSqsMin
      ? "Minimum interval must be 0s–7d (e.g. 0s, 2m, 1h)."
      : "Minimum interval must be 1m–7d (e.g. 2m, 15m, 1h).";
  }

  if (eff.kind === "cron") validateCronFields(eff, errors);
  if (eff.kind === "sqs") validateSqsFields(eff, opts?.requireQueue ?? true, errors);
  return errors;
}

function triggerKindLabel(kind: TriggerKind): string {
  if (kind === "cron") return CHECK_TRIGGER.cron?.label ?? "On a schedule";
  if (kind === "sqs") return CHECK_TRIGGER.sqs?.label ?? "SQS queue";
  return CHECK_TRIGGER.dynamic?.label ?? "Automatic";
}

function describeSqsClearedFields(
  saved: Extract<NonNullable<FeedProviderDef["trigger"]>, { kind: "sqs" }>,
  queues: readonly SqsQueueDef[],
): string[] {
  const queueObj = queues.find((q) => q.id === saved.queue);
  const queueLabel = queueObj?.name || saved.queue;
  const cleared: string[] = [];
  if (queueLabel) cleared.push(`SQS queue (${queueLabel})`);
  cleared.push(`backstop (${saved.backstop ?? DEFAULT_BACKSTOP})`);
  const matchCount = saved.match?.length ?? 0;
  if (matchCount > 0) {
    cleared.push(`${matchCount} message match ${matchCount === 1 ? "condition" : "conditions"}`);
  }
  return cleared;
}

export function describeTriggerKindSwitch(
  saved: FeedProviderDef["trigger"] | undefined,
  nextKind: TriggerKind,
  queues: readonly SqsQueueDef[],
): string | null {
  if (!saved || saved.kind === nextKind) return null;
  const fromLabel = triggerKindLabel(saved.kind);
  const toLabel = triggerKindLabel(nextKind);
  const minInterval = saved.min_interval ?? DEFAULT_MIN_INTERVAL;

  if (saved.kind === "cron") {
    const cleared: string[] = [`cron expression (${saved.cron})`];
    if (saved.jitter && saved.jitter !== "0s") cleared.push(`jitter (${saved.jitter})`);
    return `Switching from ${fromLabel} to ${toLabel} will clear the saved ${cleared.join(" and ")} on save. Minimum interval (${minInterval}) is preserved.`;
  }

  if (saved.kind === "sqs") {
    const cleared = describeSqsClearedFields(saved, queues);
    return `Switching from ${fromLabel} to ${toLabel} will clear the saved ${cleared.join(", ")} on save. Minimum interval (${minInterval}) is preserved.`;
  }

  return `Switching from ${fromLabel} to ${toLabel} replaces the schedule trigger on save. Minimum interval (${minInterval}) is preserved.`;
}

function formatUtcCronPreview(expr: string): { valid: boolean; content: ReactNode } {
  const trimmed = expr.trim();
  if (!trimmed) {
    return { valid: false, content: "Use five fields in UTC, e.g. 0 4 * * *" };
  }
  const runs = nextRuns(trimmed, 2);
  if (!runs) {
    return { valid: true, content: "No preview for this schedule. Core checks it when you save." };
  }
  if (runs.length === 0) {
    return { valid: false, content: CRON_NEVER_RUNS };
  }
  return {
    valid: true,
    content: (
      <>
        Next{" "}
        {runs.map((d, i) => (
          <Fragment key={+d}>
            {i > 0 && " · "}
            {timestamp(+d, utcPreviewDate.format(d).replace(",", ""))}
          </Fragment>
        ))}{" "}
        UTC
      </>
    ),
  };
}

export function ProviderTriggerEditor({
  saved,
  draft,
  queues,
  onChange,
  fieldErrors = {},
  showKindSwitchNotice = true,
  canResetToPreset = false,
  queueAction,
  onOpenNested,
}: Readonly<{
  saved: FeedProviderDef["trigger"] | undefined;
  draft: TriggerDraft;
  queues: readonly SqsQueueDef[];
  onChange: (next: TriggerDraft) => void;
  fieldErrors?: Readonly<Record<string, string>>;
  showKindSwitchNotice?: boolean;
  canResetToPreset?: boolean;
  queueAction?: ReactNode;
  onOpenNested?: (request: Dependency) => void;
}>) {
  const eff = resolveTriggerDraft(saved, draft);
  const switchNotice =
    showKindSwitchNotice && !draft.resetToDefault ? describeTriggerKindSwitch(saved, eff.kind, queues) : null;
  const cronPreview = eff.kind === "cron" ? formatUtcCronPreview(eff.cron) : null;

  const cronErr = fieldErrors["trigger.cron"];
  const jitterErr = fieldErrors["trigger.jitter"];
  const minIntervalErr = fieldErrors["trigger.min_interval"] ?? fieldErrors.trigger;
  const queueErr = fieldErrors["trigger.queue"];
  const backstopErr = fieldErrors["trigger.backstop"];
  const matchErr = fieldErrors["trigger.match"];

  const queueOptions = queues.map((q) => ({
    value: q.id,
    label: escapeControl(q.name || q.id),
  }));
  if (eff.queue && !queueOptions.some((o) => o.value === eff.queue)) {
    queueOptions.unshift({ value: eff.queue, label: `${escapeControl(eff.queue)} (unavailable)` });
  }

  function patch(partial: Partial<TriggerDraft>) {
    onChange({ ...draft, ...partial, resetToDefault: false });
  }

  function updateMatchRow(idx: number, partial: Partial<Pick<SqsMatchRow, "path" | "is">>) {
    const nextRows = eff.match.map((row, i) => (i === idx ? { ...row, ...partial } : row));
    patch({ match: nextRows });
  }

  function addMatchRow() {
    if (eff.match.length >= MAX_SQS_MATCH) return;
    patch({ match: [...eff.match, { id: nextMatchRowId(), path: "", is: "" }] });
  }

  function removeMatchRow(idx: number) {
    patch({ match: eff.match.filter((_, i) => i !== idx) });
  }

  return (
    <>
      <div className="field">
        <div className="row">
          <span>Check schedule</span>
          {canResetToPreset && !draft.resetToDefault && (
            <button
              type="button"
              className="text-link"
              onClick={() => onChange({ resetToDefault: true })}
            >
              Reset schedule to preset
            </button>
          )}
        </div>
        <Choice
          label="Check schedule"
          value={eff.kind}
          options={[
            { value: "dynamic", label: triggerKindLabel("dynamic") },
            { value: "cron", label: triggerKindLabel("cron") },
            { value: "sqs", label: triggerKindLabel("sqs") },
          ]}
          onChange={(v) => patch({ kind: v as TriggerKind })}
        />
      </div>

      {draft.resetToDefault && (
        <Note title="Schedule reset pending">
          <p>Saving will restore this provider&apos;s check schedule to its preset default.</p>
        </Note>
      )}

      {switchNotice && (
        <Note severity="warning" title="Schedule change resets trigger-specific options">
          <p>{switchNotice}</p>
        </Note>
      )}

      {eff.kind === "cron" && (
        <>
          <label className="field">
            <span>Cron expression</span>
            <input
              aria-label="Cron expression"
              aria-invalid={Boolean(cronErr || (cronPreview && !cronPreview.valid))}
              value={eff.cron}
              placeholder={DEFAULT_CRON}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => patch({ cron: e.target.value })}
            />
            {cronErr ? (
              <output className="red" role="alert">
                {cronErr}
              </output>
            ) : (
              cronPreview && (
                <output className={cronPreview.valid ? "muted" : "red"} aria-label="Schedule preview (UTC)">
                  {cronPreview.content}
                </output>
              )
            )}
          </label>
          <label className="field">
            <span>Jitter</span>
            <input
              aria-label="Jitter"
              aria-invalid={Boolean(jitterErr)}
              value={eff.jitter}
              placeholder={DEFAULT_JITTER}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => patch({ jitter: e.target.value })}
            />
            {jitterErr ? (
              <output className="red" role="alert">
                {jitterErr}
              </output>
            ) : (
              <span className="under">Random delay added to each scheduled run (0s–1d, e.g. 5m).</span>
            )}
          </label>
        </>
      )}

      {eff.kind === "sqs" && (
        <>
          <div className="field">
            <div className="row">
              <span>SQS queue</span>
              {queueAction}
            </div>
            <Choice
              label="SQS queue"
              value={eff.queue}
              inherited="Select a queue"
              options={queueOptions}
              create={onOpenNested ? { page: "queues", open: onOpenNested } : undefined}
              onChange={(v) => patch({ queue: v })}
            />
            {queueErr && (
              <output className="red" role="alert">
                {queueErr}
              </output>
            )}
          </div>

          <label className="field">
            <span>Backstop interval</span>
            <input
              aria-label="Backstop interval"
              aria-invalid={Boolean(backstopErr)}
              value={eff.backstop}
              placeholder={DEFAULT_BACKSTOP}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => patch({ backstop: e.target.value })}
            />
            {backstopErr ? (
              <output className="red" role="alert">
                {backstopErr}
              </output>
            ) : (
              <span className="under">Check at least this often even without queue messages (1m–7d).</span>
            )}
          </label>

          <div className="field">
            <div className="row">
              <span>Message match conditions</span>
              <button
                type="button"
                className="text-link"
                disabled={eff.match.length >= MAX_SQS_MATCH}
                onClick={addMatchRow}
              >
                <Plus size={14} /> Add condition
              </button>
            </div>
            <span className="under">
              Optional JSONPath checks on SQS or SNS message bodies. Leave empty to trigger on every message.
            </span>
            {matchErr && (
              <output className="red" role="alert">
                {matchErr}
              </output>
            )}
            {eff.match.map((row, idx) => {
              const rowErr = fieldErrors[`trigger.match[${idx}]`];
              return (
                <div key={row.id} className="header-row">
                  <div className="row">
                    <input
                      aria-label={`Condition ${idx + 1} path`}
                      aria-invalid={Boolean(rowErr)}
                      value={row.path}
                      placeholder="$.list"
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(e) => updateMatchRow(idx, { path: e.target.value })}
                    />
                    <input
                      aria-label={`Condition ${idx + 1} comparison`}
                      value={row.is}
                      placeholder='== "malware" (optional)'
                      autoComplete="off"
                      spellCheck={false}
                      onChange={(e) => updateMatchRow(idx, { is: e.target.value })}
                    />
                    <button
                      type="button"
                      className="icon"
                      aria-label={`Remove condition ${idx + 1}`}
                      onClick={() => removeMatchRow(idx)}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                  {rowErr && (
                    <output className="red" role="alert">
                      {rowErr}
                    </output>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}

      <label className="field">
        <span>Minimum interval</span>
        <input
          aria-label="Minimum interval"
          aria-invalid={Boolean(minIntervalErr)}
          value={eff.min_interval}
          placeholder={DEFAULT_MIN_INTERVAL}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => patch({ min_interval: e.target.value })}
        />
        {minIntervalErr ? (
          <output className="red" role="alert">
            {minIntervalErr}
          </output>
        ) : (
          <span className="under">Minimum time between checks, including Check now (1m–7d).</span>
        )}
      </label>
    </>
  );
}
