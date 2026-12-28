import { useState } from "react";
import { Popover } from "@base-ui/react/popover";
import { Check, ChevronDown, Clock3 } from "lucide-react";
import { errorMessage, isRangeNotRetained, retainedFromOf } from "@/api/errors";
import { useCoverage } from "@/api/queries/metrics";
import { formatSeconds } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { useShellOverlay } from "../../console/overlay-context";
import { Note } from "../../console/primitives";
import { fullTime, timestamp } from "../../console/time";
import { RangeTimeField } from "../../console/time-field";
import {
  DEFAULT_PRESET_HOURS,
  MAX_RANGE_SPAN_MS,
  PRESET_HOURS,
  SHORTEST_RANGE_MS,
  createEndpointDraft,
  editEndpointOffset,
  editEndpointText,
  presetRange,
  rangeLabel,
  resolveEndpointDraft,
  tickTime,
  type TimeSpan,
} from "../../console/time-span";

function validateCustomRange(from: number, to: number, checkedAt: number): string | null {
  if (!Number.isFinite(from) || !Number.isFinite(to)) {
    return "Enter valid start and end timestamps.";
  }
  const span = to - from;
  if (span < SHORTEST_RANGE_MS) {
    return "Choose a range of at least one minute.";
  }
  if (span > MAX_RANGE_SPAN_MS) {
    return "Custom ranges cannot exceed 366 days.";
  }
  if (to > checkedAt + 60_000) {
    return "End time cannot be in the future.";
  }
  return null;
}

export type TimePickerSource = "metrics" | "query_logs";

function parseFiniteIso(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

export function availablePresetHours(retentionS: number | null | undefined): readonly number[] {
  if (typeof retentionS !== "number" || !Number.isFinite(retentionS) || retentionS <= 0) {
    return PRESET_HOURS;
  }
  return PRESET_HOURS.filter((h) => h * 3600 <= retentionS);
}

function formatRetentionEntry(
  label: string,
  retentionS: number | null,
  retainedFromMs: number | null,
): string | null {
  const floor = retainedFromMs !== null ? fullTime(retainedFromMs).split("\n")[0] : null;
  if (retentionS !== null && floor !== null) {
    return `${label} retained ${formatSeconds(retentionS)} (from ${floor})`;
  }
  if (retentionS !== null) {
    return `${label} retained ${formatSeconds(retentionS)}`;
  }
  if (floor !== null) {
    return `${label} retained from ${floor}`;
  }
  return null;
}

export function formatRetentionHint(opts: {
  source: TimePickerSource;
  metricsRetentionS: number | null;
  metricsRetainedFromMs: number | null;
  logsRetentionS: number | null;
  logsRetainedFromMs: number | null;
}): string | null {
  if (opts.source === "query_logs") {
    const line = formatRetentionEntry("Query logs", opts.logsRetentionS, opts.logsRetainedFromMs);
    return line ? `${line}.` : null;
  }
  const parts: string[] = [];
  const metricsPart = formatRetentionEntry("Metrics", opts.metricsRetentionS, opts.metricsRetainedFromMs);
  if (metricsPart) parts.push(metricsPart);
  const showLogs =
    opts.logsRetainedFromMs !== null ||
    (opts.logsRetentionS !== null && opts.logsRetentionS !== opts.metricsRetentionS);
  if (showLogs) {
    const logsPart = formatRetentionEntry("Query logs", opts.logsRetentionS, opts.logsRetainedFromMs);
    if (logsPart) parts.push(logsPart);
  }
  return parts.length > 0 ? parts.join(" · ") + "." : null;
}

function CustomRangeForm({
  range,
  retentionHint,
  apply,
}: Readonly<{
  range: TimeSpan;
  retentionHint: string | null;
  apply: (range: TimeSpan) => void;
}>) {
  const [start, setStart] = useState(() => createEndpointDraft(range.from));
  const [end, setEnd] = useState(() => createEndpointDraft(range.to));
  const [checkedAt, setCheckedAt] = useState(() => Date.now());
  const resolvedStart = resolveEndpointDraft(start);
  const resolvedEnd = resolveEndpointDraft(end);
  const from = resolvedStart.ms;
  const to = resolvedEnd.ms;
  const validationError = validateCustomRange(from, to, checkedAt);
  const valid = validationError === null;

  return (
    <form
      className="range-form"
      onSubmit={(e) => {
        e.preventDefault();
        const now = Date.now();
        setCheckedAt(now);
        if (validateCustomRange(from, to, now) === null) apply({ from, to });
      }}
    >
      <Popover.Title className="pop-title">Custom time range</Popover.Title>
      <RangeTimeField
        label="From"
        draft={start}
        resolved={resolvedStart}
        onTextChange={(value) => {
          setStart((prev) => editEndpointText(prev, value));
          setCheckedAt(Date.now());
        }}
        onOffsetChange={(offsetMin) => {
          setStart((prev) => editEndpointOffset(prev, offsetMin));
          setCheckedAt(Date.now());
        }}
      />
      <RangeTimeField
        label="To"
        draft={end}
        resolved={resolvedEnd}
        onTextChange={(value) => {
          setEnd((prev) => editEndpointText(prev, value));
          setCheckedAt(Date.now());
        }}
        onOffsetChange={(offsetMin) => {
          setEnd((prev) => editEndpointOffset(prev, offsetMin));
          setCheckedAt(Date.now());
        }}
      />
      {validationError && <small className="amber">{validationError}</small>}
      {retentionHint && <small>{retentionHint}</small>}
      <div className="row">
        <Popover.Close className="action secondary">Cancel</Popover.Close>
        <button type="submit" className="action primary" disabled={!valid}>
          Apply
        </button>
      </div>
    </form>
  );
}

export function LiveTimePicker({
  range,
  onChange,
  source = "metrics",
}: Readonly<{
  range: TimeSpan;
  onChange: (next: TimeSpan) => void;
  source?: TimePickerSource;
}>) {
  const [open, setOpen] = useState(false);
  const active = useShellOverlay();
  const [editing, setEditing] = useState(false);
  if (!active && (open || editing)) {
    if (open) setOpen(false);
    if (editing) setEditing(false);
  }
  const coverage = useCoverage();
  const metricsRetainedFromMs = parseFiniteIso(coverage.data?.metrics.retained_from);
  const metricsRetentionS = coverage.data?.metrics.retention_s ?? null;
  const logsRetainedFromMs = parseFiniteIso(coverage.data?.query_logs.retained_from);
  const logsRetentionS = coverage.data?.query_logs.retention_s ?? null;
  const activeRetentionS = source === "query_logs" ? logsRetentionS : metricsRetentionS;
  const offeredPresets = availablePresetHours(activeRetentionS);
  const retentionHint = formatRetentionHint({
    source,
    metricsRetentionS,
    metricsRetainedFromMs,
    logsRetentionS,
    logsRetainedFromMs,
  });
  const time = tickTime(range);
  const interval = time(range.from) + " – " + time(range.to);

  function choose(value: TimeSpan) {
    onChange(value);
    setOpen(false);
  }

  return (
    <Popover.Root
      modal={false}
      open={active && open}
      onOpenChange={(v) => {
        const next = active && v;
        setOpen(next);
        if (next) setEditing(false);
      }}
    >
      <Popover.Trigger
        className="period"
        aria-label="Time range"
        title={fullTime(range.from) + " – " + fullTime(range.to)}
      >
        <Clock3 />
        <span className="range-label">{rangeLabel(range)}</span>
        <span className="short-range">{range.hours ? `${range.hours}h` : "Custom"}</span>
        {!range.hours && <span className="interval">{interval}</span>}
        <ChevronDown size={14} />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Positioner className="floating" sideOffset={6} align="end" collisionPadding={8}>
          <Popover.Popup className="popup choices time-picker">
            {editing ? (
              <CustomRangeForm range={range} retentionHint={retentionHint} apply={choose} />
            ) : (
              <>
                <Popover.Title className="sr">Time range</Popover.Title>
                {offeredPresets.map((h) => (
                  <button
                    type="button"
                    className="option"
                    key={h}
                    onClick={() => choose(presetRange(h, Date.now()))}
                    aria-pressed={h === range.hours}
                  >
                    {rangeLabel({ from: 0, to: 0, hours: h })}
                    <Check className="single-check" aria-hidden size={14} />
                  </button>
                ))}
                <button
                  type="button"
                  className="option"
                  onClick={() => setEditing(true)}
                  aria-pressed={!range.hours}
                >
                  Custom <Check className="single-check" aria-hidden size={14} />
                </button>
                {retentionHint && <small className="filter-mode-hint">{retentionHint}</small>}
              </>
            )}
          </Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}

/**
 * Renders Core's `422 range_not_retained` refusal with the oldest retained instant and a quick
 * reset action, or a standard retryable error notice for any other failure.
 */
export function RangeErrorNote({
  error,
  title,
  onRetry,
  onResetRange,
}: Readonly<{
  error: unknown;
  title: string;
  onRetry: () => void;
  onResetRange?: (next: TimeSpan) => void;
}>) {
  if (isRangeNotRetained(error)) {
    const retainedFrom = retainedFromOf(error);
    return (
      <div role="alert">
        <Note severity="warning" title="Outside retained history">
          <p>
            {retainedFrom ? (
              <>This range ends before the oldest data Core keeps ({timestamp(retainedFrom)}).</>
            ) : (
              errorMessage(error)
            )}
          </p>
          {onResetRange && (
            <div className="live-banner-actions">
              <button
                type="button"
                className="action secondary"
                onClick={() => onResetRange(presetRange(DEFAULT_PRESET_HOURS))}
              >
                Reset to last 24 hours
              </button>
            </div>
          )}
        </Note>
      </div>
    );
  }
  return (
    <div role="alert">
      <Note severity="critical" title={title}>
        <p>{errorMessage(error)}</p>
        <div className="live-banner-actions">
          <button type="button" className="action secondary" onClick={onRetry}>
            Retry
          </button>
        </div>
      </Note>
    </div>
  );
}

function formatIncompleteReason(reason?: string | null): string {
  const trimmed = reason?.trim();
  if (!trimmed) {
    return "Core reached a result limit for this range; some series or entries were omitted.";
  }
  if (trimmed === "device_cap") {
    return "Core reached its device limit for this range; additional devices were omitted.";
  }
  if (trimmed === "row_cap") {
    return "Core reached its row limit for this range; additional rows were omitted.";
  }
  return escapeControl(trimmed);
}

export function ClippedRangeNote({
  range,
  hideClipped = false,
  hideIncomplete = false,
}: Readonly<{
  range?: {
    clipped?: boolean;
    retained_from?: string | null;
    complete?: boolean;
    incomplete_reason?: string | null;
  } | null;
  hideClipped?: boolean;
  hideIncomplete?: boolean;
}>) {
  if (!range) return null;
  const showClipped = !hideClipped && Boolean(range.clipped);
  const showIncomplete = !hideIncomplete && range.complete === false;
  if (!showClipped && !showIncomplete) return null;
  return (
    <>
      {showClipped && (
        <Note title="Showing retained range">
          <p>
            {range.retained_from ? (
              <>Older data is no longer retained. Showing from {timestamp(range.retained_from)}.</>
            ) : (
              "Older data in the selected range is no longer retained."
            )}
          </p>
        </Note>
      )}
      {showIncomplete && (
        <Note severity="warning" title="Partial results">
          <p>{formatIncompleteReason(range.incomplete_reason)}</p>
        </Note>
      )}
    </>
  );
}
