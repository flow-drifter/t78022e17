import { useRef, useState } from "react";
import { ChartFilters } from "./chart-filters";
import { fmt } from "./routes";
import { SHORTEST_RANGE_MS, type TimeSpan } from "./time-span";

export type ChartPart = [colour: string, count: number, label: string];
export type ChartPoint = {
  time: number;
  end?: number;
  total: number | null;
  parts: ChartPart[];
  note?: string;
  missing?: boolean;
};
export type ChartThreshold = { value: number; label: string; tone?: "amber" | "blue" };

const day = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short" });
const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

function formatClockStamp(t: number, precise: boolean) {
  const label = clock.format(t);
  if (!precise) return label.slice(0, 5);
  const ms = Math.floor(t % 1000);
  return ms ? label + "." + String(ms).padStart(3, "0") : label;
}

export function interval({ time, end }: Pick<ChartPoint, "time" | "end">) {
  if (end === undefined) return day.format(time);
  const precise = Boolean(time % 60000 || end % 60000);
  const next = day.format(time) !== day.format(end) ? day.format(end) + " " : "";
  return day.format(time) + " " + formatClockStamp(time, precise) + " – " + next + formatClockStamp(end, precise);
}

// Keep the primary series first in the tooltip and on top of the stack.
function BarStack({ peak, values }: Readonly<{ peak: number; values: readonly ChartPart[] }>) {
  const total = values.reduce((sum, [, count]) => sum + count, 0);
  if (!total) return null;
  return (
    <div className="bar-stack" style={{ height: `${(total / peak) * 100}%` }}>
      {values.map(
        ([colour, count], i) =>
          count > 0 && <span key={colour} style={{ background: `var(--${colour})`, flex: count, order: i === 0 ? 1 : 0 }} />,
      )}
    </div>
  );
}

function isMissingPoint(p: ChartPoint): boolean {
  return p.missing ?? p.total === null;
}

function describePointTotal(p: ChartPoint, unit: string): string | undefined {
  if (isMissingPoint(p)) return "Data unavailable";
  if (p.total === null) return undefined;
  return unit + " " + fmt(p.total);
}

function describeChartPoint(p: ChartPoint, unit: string) {
  return [
    interval(p),
    describePointTotal(p, unit),
    ...(p.parts.length > 1 ? p.parts.map(([, count, label]) => label + " " + fmt(count)) : []),
    p.note,
  ]
    .filter(Boolean)
    .join(", ");
}

function nextChartIndex(key: string, current: number, length: number): number | null {
  if (key === "Home") return 0;
  if (key === "End") return length - 1;
  if (key === "ArrowLeft" || key === "ArrowDown") return Math.max(0, current - 1);
  if (key === "ArrowRight" || key === "ArrowUp") return Math.min(length - 1, current + 1);
  return null;
}

function MiniChartBars({
  points,
  summary,
  peak,
}: Readonly<{ points: readonly ChartPoint[]; summary: string; peak: number }>) {
  return (
    <figure className="bars mini" aria-label={summary} title={summary}>
      {points.map((p) => (
        <div key={`${p.time}-${p.end ?? ""}`} className={"bucket" + (isMissingPoint(p) ? " missing" : "")}>
          <BarStack peak={peak} values={p.parts} />
        </div>
      ))}
    </figure>
  );
}

function ChartTooltipPoint({ point, unit }: Readonly<{ point: ChartPoint; unit: string }>) {
  return (
    <>
      <strong>{interval(point)}</strong>
      {isMissingPoint(point) ? (
        "Data unavailable"
      ) : (
        <>
          {point.total !== null && (
            <div>
              {unit}
              <b>{fmt(point.total)}</b>
            </div>
          )}
          {point.parts.length > 1 && (
            <div className="chart-values">
              {point.parts.map(([tone, count, label]) => (
                <span key={label}>
                  {label}
                  <b style={{ color: tone === "blue-fill" ? "var(--blue)" : "var(--" + tone + ")" }}>{fmt(count)}</b>
                </span>
              ))}
            </div>
          )}
          {point.note}
        </>
      )}
    </>
  );
}

function ChartTooltip({
  points,
  point,
  hover,
  lo,
  hi,
  unit,
}: Readonly<{
  points: readonly ChartPoint[];
  point: ChartPoint;
  hover: number;
  lo: number;
  hi: number;
  unit: string;
}>) {
  const spanSelection = lo >= 0 && hi > lo ? { start: points[lo], end: points[hi] } : undefined;
  return (
    <div
      className="chart-tip"
      aria-hidden="true"
      data-side={hover < points.length / 2 ? "right" : "left"}
      style={{ "--position": `${((hover + 0.5) / points.length) * 100}%` } as React.CSSProperties}
    >
      {spanSelection?.start && spanSelection.end ? (
        interval({ ...spanSelection.start, end: spanSelection.end.end })
      ) : (
        <ChartTooltipPoint point={point} unit={unit} />
      )}
    </div>
  );
}

export function ChartBars({
  points,
  summary,
  unit,
  mini = false,
  empty,
  peak,
  threshold,
  className = "",
  zoom,
}: Readonly<{
  points: readonly ChartPoint[];
  summary: string;
  unit: string;
  mini?: boolean;
  empty?: string;
  peak?: number;
  threshold?: ChartThreshold;
  className?: string;
  zoom?: { range: TimeSpan; select: (span: TimeSpan) => void };
}>) {
  const [hover, setHover] = useState<number | null>(null);
  const [anchor, setAnchor] = useState<number | null>(null);
  const touchStart = useRef(0);
  const dataMax = Math.max(peak ?? 1, ...points.map((p) => p.total ?? 0));
  const showThreshold =
    !mini &&
    threshold !== undefined &&
    threshold.value > 0 &&
    dataMax > 0 &&
    threshold.value <= dataMax * 3;
  const max = showThreshold ? Math.max(dataMax, threshold.value) : dataMax;
  const first = points[0];
  if (!first) return <p>Data unavailable</p>;
  if (mini) return <MiniChartBars points={points} summary={summary} peak={max} />;

  const point = hover === null ? undefined : points[hover];
  const lo = Math.min(anchor ?? -1, hover ?? -1);
  const hi = Math.max(anchor ?? -1, hover ?? -1);
  const selectable = !!zoom;
  const emptyText = empty ?? (unit === "Changes" ? "No record changes" : "No queries recorded");
  const indexAt = (e: React.PointerEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    return Math.min(points.length - 1, Math.max(0, Math.floor(((e.clientX - box.left) * points.length) / box.width)));
  };
  function cancel() {
    setAnchor(null);
    setHover(null);
  }
  function select(a: number, b: number) {
    if (!zoom) return;
    const { range } = zoom;
    const start = points[Math.min(a, b)]?.time;
    const end = points[Math.max(a, b)]?.end;
    if (start == null || end == null) return;
    // Keep the smallest selection centred on the chosen bars and inside the current window.
    const duration = Math.max(SHORTEST_RANGE_MS, end - start);
    const from = Math.max(range.from, Math.min(range.to - duration, (start + end - duration) / 2));
    if (duration < range.to - range.from) zoom.select({ from, to: from + duration });
    cancel();
  }
  function handleKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const i = hover ?? 0;
    const next = nextChartIndex(e.key, i, points.length);
    if (selectable && (e.key === "Enter" || e.key === " ")) {
      select(anchor ?? i, i);
    } else if (e.key === "Escape") {
      cancel();
    } else if (next !== null) {
      setAnchor(selectable && e.shiftKey ? (anchor ?? i) : null);
      setHover(next);
    } else {
      return;
    }
    e.preventDefault();
    e.stopPropagation();
  }
  return (
    <div
      className={"bars " + className}
      role="slider"
      aria-label={summary}
      aria-valuemin={1}
      aria-valuemax={points.length}
      aria-valuenow={(hover ?? 0) + 1}
      aria-valuetext={describeChartPoint(point ?? first, unit)}
      tabIndex={0}
      data-zoom={selectable || undefined}
      onFocus={() => setHover((index) => index ?? 0)}
      onPointerMove={(e) => setHover(indexAt(e))}
      onPointerEnter={(e) => setHover(indexAt(e))}
      onPointerLeave={(e) => {
        if (e.pointerType !== "touch" && anchor === null) setHover(null);
      }}
      onPointerDown={(e) => {
        if (e.button !== 0 || !e.isPrimary) return;
        if (e.pointerType === "touch") {
          touchStart.current = e.clientX;
          e.currentTarget.focus({ preventScroll: true });
        }
        setHover(indexAt(e));
        if (selectable) {
          e.currentTarget.setPointerCapture(e.pointerId);
          setAnchor(indexAt(e));
        }
      }}
      onPointerCancel={cancel}
      onPointerUp={(e) => {
        if (anchor === null || !e.isPrimary) return;
        if (e.pointerType === "touch" && Math.abs(e.clientX - touchStart.current) < 8) {
          setAnchor(null);
          setHover(indexAt(e));
        } else select(anchor, indexAt(e));
      }}
      onBlur={cancel}
      onKeyDown={handleKeyDown}
    >
      {points.map((p, i) => {
        const marked = i === hover || (lo >= 0 && i >= lo && i <= hi);
        return (
          <div key={`${p.time}-${p.end ?? ""}`} className={"bucket" + (isMissingPoint(p) ? " missing" : "") + (marked ? " marked" : "")}>
            <BarStack peak={max} values={p.parts} />
          </div>
        );
      })}
      {showThreshold && (
        <div
          className={"chart-threshold " + (threshold.tone ?? "amber")}
          style={{ bottom: `${Math.min(100, (threshold.value / max) * 100)}%` }}
          title={threshold.label}
          aria-hidden="true"
        />
      )}
      {!point && points.every((p) => !isMissingPoint(p) && (p.total === 0 || p.total === null)) && (
        <small className="chart-empty">{emptyText}</small>
      )}
      {point && hover !== null && <ChartTooltip points={points} point={point} hover={hover} lo={lo} hi={hi} unit={unit} />}
    </div>
  );
}

export interface ChangeSeriesPoint {
  time: number;
  end?: number;
  added: number | null;
  removed: number | null;
  total?: number | null;
}

function buildChangePoint(
  s: ChangeSeriesPoint,
  end: number | undefined,
  showAdded: boolean,
  showRemoved: boolean,
): ChartPoint {
  const missing = s.added === null && s.removed === null;
  if (missing) {
    return { time: s.time, end, total: null, parts: [], missing: true };
  }
  const added = s.added ?? 0;
  const removed = s.removed ?? 0;
  const parts: ChartPart[] = [];
  if (showAdded) parts.push(["mint", added, "Added"]);
  if (showRemoved) parts.push(["coral", removed, "Removed"]);
  return {
    time: s.time,
    end,
    total: (showAdded ? added : 0) + (showRemoved ? removed : 0),
    parts,
    note: s.total == null ? undefined : fmt(s.total) + " active records",
  };
}

export function ChangeChart({
  series,
  label,
  range,
}: Readonly<{
  series: readonly ChangeSeriesPoint[];
  label: string;
  range?: TimeSpan;
}>) {
  const [selected, setSelected] = useState<string[]>([]);
  const added = series.reduce((sum, row) => sum + (row.added ?? 0), 0);
  const removed = series.reduce((sum, row) => sum + (row.removed ?? 0), 0);
  const showAdded = !selected.length || selected.includes("Added");
  const showRemoved = !selected.length || selected.includes("Removed");
  return (
    <>
      <ChartFilters
        className="decision-figures figures change-figures"
        label="Filter record changes"
        items={[
          { id: "Added", colour: "green" },
          { id: "Removed", colour: "red" },
        ]}
        selected={selected}
        onChange={setSelected}
      >
        {(name) => (
          <>
            <small>{name}</small>
            <strong>{name === "Added" ? "+" + fmt(added) : "−" + fmt(removed)}</strong>
          </>
        )}
      </ChartFilters>
      <ChartBars
        className="changes"
        summary={
          label +
          (showAdded ? ", " + fmt(added) + " added" : "") +
          (showRemoved ? ", " + fmt(removed) + " removed" : "")
        }
        unit="Changes"
        points={series.map((s, i) =>
          buildChangePoint(s, s.end ?? (range ? (series[i + 1]?.time ?? range.to) : undefined), showAdded, showRemoved),
        )}
      />
    </>
  );
}
