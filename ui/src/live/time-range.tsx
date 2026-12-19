import { useState } from "react";
import { Popover } from "@base-ui/react/popover";
import { Check, ChevronDown, Clock3 } from "lucide-react";
import { errorMessage, isRangeNotRetained, retainedFromOf } from "@/api/errors";
import { useCoverage } from "@/api/queries/metrics";
import { formatSeconds } from "@/lib/format";
import { Note } from "../../console/primitives";
import { fullTime, timestamp } from "../../console/time";
import {
  DEFAULT_PRESET_HOURS,
  MAX_RANGE_SPAN_MS,
  PRESET_HOURS,
  SHORTEST_RANGE_MS,
  presetRange,
  rangeLabel,
  tickTime,
  type TimeSpan,
} from "../../console/time-span";

function localTime(ms: number): string {
  const date = new Date(ms);
  return new Date(ms - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 19);
}

function CustomRangeForm({
  range,
  retainedFromMs,
  retentionS,
  apply,
}: Readonly<{
  range: TimeSpan;
  retainedFromMs: number | null;
  retentionS: number | null;
  apply: (range: TimeSpan) => void;
}>) {
  const [start, setStart] = useState(() => localTime(range.from));
  const [end, setEnd] = useState(() => localTime(range.to));
  const [openedAt] = useState(() => Date.now());
  const from = Date.parse(start);
  const to = Date.parse(end);
  const span = to - from;
  const valid =
    Number.isFinite(from) &&
    Number.isFinite(to) &&
    span >= SHORTEST_RANGE_MS &&
    span <= MAX_RANGE_SPAN_MS &&
    to <= openedAt + 60_000;

  let hint = "Choose a range of at least one minute ending no later than now.";
  if (retentionS !== null && retainedFromMs !== null) {
    hint = `Metrics retention is ${formatSeconds(retentionS)} (from ${fullTime(retainedFromMs).split("\n")[0]}).`;
  } else if (retentionS !== null) {
    hint = `Metrics retention is ${formatSeconds(retentionS)}.`;
  }

  return (
    <form
      className="range-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (valid) apply({ from, to });
      }}
    >
      <Popover.Title className="pop-title">Custom time range</Popover.Title>
      <label>
        <span>From</span>
        <input
          type="datetime-local"
          required
          step={1}
          max={localTime(openedAt)}
          value={start}
          onChange={(e) => setStart(e.target.value)}
        />
      </label>
      <label>
        <span>To</span>
        <input
          type="datetime-local"
          required
          step={1}
          max={localTime(openedAt)}
          value={end}
          onChange={(e) => setEnd(e.target.value)}
        />
      </label>
      <small className={valid ? "" : "amber"}>{hint}</small>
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
}: Readonly<{
  range: TimeSpan;
  onChange: (next: TimeSpan) => void;
}>) {
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const coverage = useCoverage();
  const retainedFromIso = coverage.data?.metrics.retained_from ?? null;
  const retainedFromMs = retainedFromIso ? Date.parse(retainedFromIso) : null;
  const retentionS = coverage.data?.metrics.retention_s ?? null;
  const time = tickTime(range);
  const interval = time(range.from) + " – " + time(range.to);

  function choose(value: TimeSpan) {
    onChange(value);
    setOpen(false);
  }

  return (
    <Popover.Root
      modal={false}
      open={open}
      onOpenChange={(v) => {
        setOpen(v);
        if (v) setEditing(false);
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
              <CustomRangeForm
                range={range}
                retainedFromMs={retainedFromMs !== null && Number.isFinite(retainedFromMs) ? retainedFromMs : null}
                retentionS={retentionS}
                apply={choose}
              />
            ) : (
              <>
                <Popover.Title className="sr">Time range</Popover.Title>
                {PRESET_HOURS.map((h) => (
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
    );
  }
  return (
    <Note severity="critical" title={title}>
      <p>{errorMessage(error)}</p>
      <div className="live-banner-actions">
        <button type="button" className="action secondary" onClick={onRetry}>
          Retry
        </button>
      </div>
    </Note>
  );
}

export function ClippedRangeNote({
  range,
}: Readonly<{
  range?: { clipped?: boolean; retained_from?: string | null } | null;
}>) {
  if (!range?.clipped) return null;
  return (
    <Note title="Showing retained range">
      <p>
        {range.retained_from ? (
          <>Older data is no longer retained. Showing from {timestamp(range.retained_from)}.</>
        ) : (
          "Older data in the selected range is no longer retained."
        )}
      </p>
    </Note>
  );
}
