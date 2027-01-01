import { fullTime } from "./time";
import { useState } from "react";
import { Popover } from "@base-ui/react/popover";
import { Check, ChevronDown, Clock3 } from "lucide-react";
import { sampleTime, preset, rangeLabel, shortestRange, tickTime, type TimeSpan } from "./model";
import { RangeTimeField } from "./time-field";
import {
  PRESET_HOURS,
  createEndpointDraft,
  editEndpointOffset,
  editEndpointText,
  queryTime,
  parsePresetHours,
  resolveEndpointDraft,
} from "./time-span";

const hours: readonly number[] = PRESET_HOURS;

export function readQueryWindow(): { period: TimeSpan; zoom?: TimeSpan } {
  const params = new URLSearchParams(location.hash.split("?")[1]);
  function span(start: string, end: string) {
    const from = Date.parse(params.get(start) ?? "");
    const to = Date.parse(params.get(end) ?? "");
    if (from >= 0 && to <= Date.now() + 1000 && to - from >= shortestRange && to - from <= 72 * 3600000)
      return { from, to };
  }
  const range = span("from", "to");
  const parent = span("parent_from", "parent_to");
  const hasParent = params.has("parent_from") || params.has("parent_to");
  const zoom = range && parent && range.from >= parent.from && range.to <= parent.to ? range : undefined;
  const base = zoom ? parent : range;
  const presetHours = parsePresetHours(params.get("window"));
  const matchesPreset =
    base !== undefined &&
    presetHours !== undefined &&
    (!hasParent || zoom !== undefined) &&
    base.to - base.from === presetHours * 3600000;
  return {
    period: matchesPreset ? preset(presetHours, base.to) : (base ?? preset(24)),
    zoom,
  };
}

export function writeQueryWindow(params: URLSearchParams, period: TimeSpan, zoom?: TimeSpan) {
  const range = zoom ?? period;
  params.set("from", new Date(range.from).toISOString());
  params.set("to", new Date(range.to).toISOString());
  if (zoom) {
    params.set("parent_from", new Date(period.from).toISOString());
    params.set("parent_to", new Date(period.to).toISOString());
  }
  if (period.hours !== undefined && hours.includes(period.hours)) {
    params.set("window", `${period.hours}h`);
  }
  params.set("sample", String(sampleTime));
}

type Props = { range: TimeSpan; apply: (range: TimeSpan) => void };

function CustomRange({ range, apply }: Readonly<Props>) {
  // The window moves on while the form is open. Start a minute inside it.
  const [start, setStart] = useState(() => createEndpointDraft(Math.max(range.from, preset(72, Date.now()).from + shortestRange)));
  const [end, setEnd] = useState(() => createEndpointDraft(range.to));
  const resolvedStart = resolveEndpointDraft(start);
  const resolvedEnd = resolveEndpointDraft(end);
  const from = resolvedStart.ms;
  const to = resolvedEnd.ms;
  const bounds = preset(72, Date.now());
  const valid =
    Number.isFinite(from) &&
    Number.isFinite(to) &&
    from >= bounds.from &&
    to <= bounds.to &&
    to - from >= shortestRange;
  return (
    <form
      className="range-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (valid) apply({ from, to });
      }}
    >
      <Popover.Title className="pop-title">Custom time range</Popover.Title>
      <RangeTimeField
        label="From"
        draft={start}
        resolved={resolvedStart}
        problem={from < bounds.from ? "The earliest start is " + queryTime(bounds.from) + "." : undefined}
        onTextChange={(value) => setStart((prev) => editEndpointText(prev, value))}
        onOffsetChange={(offsetMin) => setStart((prev) => editEndpointOffset(prev, offsetMin))}
      />
      <RangeTimeField
        label="To"
        draft={end}
        resolved={resolvedEnd}
        problem={to > bounds.to ? "The latest end is now." : undefined}
        onTextChange={(value) => setEnd((prev) => editEndpointText(prev, value))}
        onOffsetChange={(offsetMin) => setEnd((prev) => editEndpointOffset(prev, offsetMin))}
      />
      <small className={valid ? "" : "amber"}>Choose at least one minute within the last 72 hours.</small>
      <div className="row">
        <Popover.Close className="action secondary">Cancel</Popover.Close>
        <button type="submit" className="action primary" disabled={!valid}>
          Apply
        </button>
      </div>
    </form>
  );
}

export function TimePicker({ range, apply }: Readonly<Props>) {
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const time = tickTime(range);
  const interval = time(range.from) + " – " + time(range.to);
  function choose(value: TimeSpan) {
    apply(value);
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
      <Popover.Trigger className="period" aria-label="Time range" title={fullTime(range.from) + " – " + fullTime(range.to)}>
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
              <CustomRange range={range} apply={choose} />
            ) : (
              <>
                <Popover.Title className="sr">Time range</Popover.Title>
                {hours.map((h) => preset(h, Date.now())).map((p) => (
                  <button className="option" key={p.hours} onClick={() => choose(p)} aria-pressed={p.hours === range.hours}>
                    {rangeLabel(p)}
                    <Check className="single-check" aria-hidden size={14} />
                  </button>
                ))}
                <button className="option" onClick={() => setEditing(true)} aria-pressed={!range.hours}>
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
