import { fullTime } from "./time";
import { useState } from "react";
import { Popover } from "@base-ui/react/popover";
import { Check, ChevronDown, Clock3 } from "lucide-react";
import { sampleTime, preset, rangeLabel, shortestRange, tickTime, type TimeSpan } from "./model";

const hours = [1, 6, 24, 48, 72];

export function readQueryWindow() {
  const params = new URLSearchParams(location.hash.split("?")[1]);
  function span(start: string, end: string) {
    const from = Date.parse(params.get(start) ?? "");
    const to = Date.parse(params.get(end) ?? "");
    if (from >= 0 && to <= Date.now() + 1000 && to - from >= shortestRange && to - from <= 72 * 3600000)
      return { from, to };
  }
  const range = span("from", "to");
  const parent = span("parentFrom", "parentTo");
  const zoom = range && parent && range.from >= parent.from && range.to <= parent.to ? range : undefined;
  const period = (zoom ? parent : range) ?? preset(24);
  const duration = (period.to - period.from) / 3600000;
  return {
    period: hours.includes(duration) && Math.abs(period.to - Date.now()) < 60000 ? preset(duration, period.to) : period,
    zoom,
  };
}

export function writeQueryWindow(params: URLSearchParams, period: TimeSpan, zoom?: TimeSpan) {
  const range = zoom ?? period;
  params.set("from", new Date(range.from).toISOString());
  params.set("to", new Date(range.to).toISOString());
  if (zoom) {
    params.set("parentFrom", new Date(period.from).toISOString());
    params.set("parentTo", new Date(period.to).toISOString());
  }
  params.set("sample", String(sampleTime));
}

// datetime-local uses the browser's time zone, just like the query table.
function localTime(ms: number) {
  const date = new Date(ms);
  return new Date(ms - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 19);
}

type Props = { range: TimeSpan; apply: (range: TimeSpan) => void };

function CustomRange({ range, apply }: Props) {
  const [start, setStart] = useState(localTime(range.from));
  const [end, setEnd] = useState(localTime(range.to));
  const from = Date.parse(start),
    to = Date.parse(end);
  const bounds = preset(72, Date.now());
  const valid = from >= bounds.from && to <= bounds.to && to - from >= shortestRange;
  const limits = { type: "datetime-local", required: true, step: 1, min: localTime(bounds.from), max: localTime(bounds.to) };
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
        <input {...limits} value={start} onChange={(e) => setStart(e.target.value)} />
      </label>
      <label>
        <span>To</span>
        <input {...limits} value={end} onChange={(e) => setEnd(e.target.value)} />
      </label>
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

export function TimePicker({ range, apply }: Props) {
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
