import { useId, useRef, useState } from "react";
import { ChartFilters } from "./chart-filters";
import { fmt } from "./routes";
import { fullTime } from "./time";
import { SHORTEST_RANGE_MS, type TimeSpan } from "./time-span";

export type ChartPart = [colour: string, count: number, label: string];
export type ChartPoint = {
  time: number;
  end?: number;
  total: number | null;
  parts: ChartPart[];
  note?: string;
  missing?: boolean;
  expiredBefore?: string;
  /** Before the first reading there is. */
  beforeData?: boolean;
};
export type ChartThreshold = { value: number; label: string; tone?: "amber" | "blue" };

// Keep the server's step grid across the expired prefix. A long historical range
// can dwarf the retained part, so coarsen only the prefix to bound the bucket count.
export function expiredChartPoints(range: TimeSpan, expiredBefore?: string | null, stepS?: number): ChartPoint[] {
  if (!expiredBefore) return [];
  const cutoff = Math.min(Date.parse(expiredBefore), range.to);
  if (Number.isNaN(cutoff) || cutoff <= range.from) return [];
  const duration = cutoff - range.from;
  const grid = stepS && stepS > 0 ? stepS * 1000 : SHORTEST_RANGE_MS;
  const limit = stepS ? 300 : 100;
  const step = grid * Math.ceil(duration / grid / limit);
  const points: ChartPoint[] = [];
  for (let time = range.from; time < cutoff;) {
    const end = Math.min(cutoff, (Math.floor(time / step) + 1) * step);
    points.push({ time, end, total: null, parts: [], expiredBefore });
    time = end;
  }
  return points;
}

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
  // Shares rather than the counts: flex leaves the bar short when these add up to less than one.
  return (
    <div className="bar-stack" style={{ height: `${(total / peak) * 100}%` }}>
      {values.map(
        ([colour, count], i) =>
          count > 0 && <span key={colour} style={{ background: `var(--${colour})`, flex: (count / total) * 100, order: i === 0 ? 1 : 0 }} />,
      )}
    </div>
  );
}

function isMissingPoint(p: ChartPoint): boolean {
  return p.missing ?? p.total === null;
}

/**
 * Marks the gap at the start, after what has expired, if it reaches back before the first reading in the store.
 * A gap that starts later is one that Core had readings before.
 */
function markBeforeData(points: readonly ChartPoint[], firstReading: number | undefined): readonly ChartPoint[] {
  const start = points.findLastIndex((p) => p.expiredBefore) + 1;
  const first = points[start];
  if (firstReading === undefined || !first || !isMissingPoint(first) || (first.end ?? first.time) > firstReading) return points;
  const next = points.findIndex((p, i) => i > start && !isMissingPoint(p));
  const stop = next === -1 ? points.length : next;
  return points.map((p, i) => (i >= start && i < stop ? { ...p, beforeData: true } : p));
}

const EXPIRED = { label: "Expired" };
const NO_DATA_YET = { label: "No data yet" };
const GAP = { label: undefined };

/**
 * Steps from before the query log began, which its totals count as 0, have no data yet, and nothing of them
 * expired. The step that it began in stays, and so does all from the first one with a count.
 */
export function markBeforeLog(points: readonly ChartPoint[], logsBegan: string | null | undefined): ChartPoint[] {
  const began = Date.parse(logsBegan ?? "");
  const counted = points.findIndex((p) => p.total);
  return points.map((p, i) =>
    (counted === -1 || i < counted) && p.end !== undefined && p.end <= began
      ? { time: p.time, end: p.end, total: null, parts: [], beforeData: true }
      : p,
  );
}

/** Whether steps can be of different lengths: those before the kept ones are coarser in a long range. */
const isTimed = (first: ChartPoint | undefined) => Boolean(first?.expiredBefore ?? first?.beforeData);

/** What a part without data is. Only time at the start of a chart has a label. */
function gapOf(p: ChartPoint): { label?: string } | undefined {
  if (p.expiredBefore) return EXPIRED;
  if (p.beforeData) return NO_DATA_YET;
  return isMissingPoint(p) ? GAP : undefined;
}

function describePointTotal(p: ChartPoint, unit: string): string | undefined {
  if (p.expiredBefore) {
    const fraction = /\.\d+/.exec(p.expiredBefore)?.[0] ?? "";
    return "Expired before " + fullTime(p.expiredBefore).replaceAll(" UTC", fraction + " UTC");
  }
  if (p.beforeData) return NO_DATA_YET.label;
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
      <ChartBuckets
        points={points}
        buckets={points.map((p) => (
          <div key={`${p.time}-${p.end ?? ""}`} className="bucket">
            <BarStack peak={peak} values={p.parts} />
          </div>
        ))}
      />
    </figure>
  );
}

function ChartTooltipPoint({ point, unit }: Readonly<{ point: ChartPoint; unit: string }>) {
  return (
    <>
      <strong>{interval(point)}</strong>
      {isMissingPoint(point) ? (
        <span className="chart-gap">{[describePointTotal(point, unit), point.note].filter(Boolean).join(" · ")}</span>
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

function clampZoomSpan(span: TimeSpan, bounds: TimeSpan): TimeSpan | null {
  if (span.to <= bounds.from || span.from >= bounds.to) return null;
  const from = Math.max(bounds.from, span.from);
  const to = Math.min(bounds.to, span.to);
  const boundsSpan = bounds.to - bounds.from;
  if (to - from >= boundsSpan) return null;
  if (to - from >= SHORTEST_RANGE_MS) return { from, to };
  if (boundsSpan <= SHORTEST_RANGE_MS) return null;
  const centered = Math.max(
    bounds.from,
    Math.min(bounds.to - SHORTEST_RANGE_MS, (from + to - SHORTEST_RANGE_MS) / 2),
  );
  return { from: centered, to: centered + SHORTEST_RANGE_MS };
}

function resolveZoomSpan(
  points: readonly ChartPoint[],
  range: TimeSpan | undefined,
  currentBounds: TimeSpan | undefined,
  a: number,
  b: number,
): TimeSpan | null {
  if (!range) return null;
  const start = points[Math.min(a, b)]?.time;
  const end = points[Math.max(a, b)]?.end;
  if (start == null || end == null) return null;
  // Keep the smallest selection centred on the chosen bars and inside the current window.
  const duration = Math.max(SHORTEST_RANGE_MS, end - start);
  const from = Math.max(range.from, Math.min(range.to - duration, (start + end - duration) / 2));
  if (duration >= range.to - range.from) return null;
  const span = { from, to: from + duration };
  return currentBounds ? clampZoomSpan(span, currentBounds) : span;
}

function describeSelection(
  points: readonly ChartPoint[],
  range: TimeSpan | undefined,
  currentBounds: TimeSpan | undefined,
  lo: number,
  hi: number,
): string | undefined {
  const start = points[lo];
  const end = points[hi];
  if (!start || !end) return undefined;
  const target = resolveZoomSpan(points, range, currentBounds, lo, hi);
  if (target) {
    return `Selected range ${interval({ time: target.from, end: target.to })}, press Enter to zoom`;
  }
  return `Selected range ${interval({ ...start, end: end.end })}`;
}

function ChartTooltip({
  points,
  point,
  hover,
  lo,
  hi,
  range,
  currentBounds,
  unit,
}: Readonly<{
  points: readonly ChartPoint[];
  point: ChartPoint;
  hover: number;
  lo: number;
  hi: number;
  range?: TimeSpan;
  currentBounds?: TimeSpan;
  unit: string;
}>) {
  const first = points[0];
  const end = points.at(-1)?.end;
  const position = first && isTimed(first) && end !== undefined && point.end !== undefined
    ? ((point.time + point.end) / 2 - first.time) / (end - first.time)
    : (hover + 0.5) / points.length;
  const spanSelection = lo >= 0 && hi > lo ? { start: points[lo], end: points[hi] } : undefined;
  const zoomTarget = spanSelection ? resolveZoomSpan(points, range, currentBounds, lo, hi) : null;
  let selectionLabel: string | undefined;
  if (zoomTarget) {
    selectionLabel = interval({ time: zoomTarget.from, end: zoomTarget.to });
  } else if (spanSelection?.start && spanSelection.end) {
    selectionLabel = interval({ ...spanSelection.start, end: spanSelection.end.end });
  }
  return (
    <div
      className="chart-tip"
      aria-hidden="true"
      data-side={position < 0.5 ? "right" : "left"}
      style={{ "--position": `${position * 100}%` } as React.CSSProperties}
    >
      {selectionLabel ?? <ChartTooltipPoint point={point} unit={unit} />}
    </div>
  );
}

function pointIndexAt(e: React.PointerEvent<HTMLDivElement>, points: readonly ChartPoint[]) {
  const box = e.currentTarget.getBoundingClientRect();
  const last = points.length - 1;
  if (!isTimed(points[0])) {
    return Math.min(last, Math.max(0, Math.floor(((e.clientX - box.left) * points.length) / box.width)));
  }
  // Respect the rendered widths of clipped buckets and the minimum hit area for tiny gaps.
  const buckets = e.currentTarget.getElementsByClassName("bucket");
  let left = 0;
  let right = last;
  while (left < right) {
    const mid = Math.floor((left + right) / 2);
    const bucket = buckets[mid];
    if (bucket && e.clientX < bucket.getBoundingClientRect().right) right = mid;
    else left = mid + 1;
  }
  return left;
}

/** The buckets, with each part without data grouped into one area. */
function ChartBuckets({ points, buckets }: Readonly<{ points: readonly ChartPoint[]; buckets: readonly React.ReactNode[] }>) {
  const timed = isTimed(points[0]);
  const shown: React.ReactNode[] = [];
  for (let start = 0, stop; start < points.length; start = stop) {
    const first = points[start];
    const gap = first && gapOf(first);
    if (!gap) {
      shown.push(buckets[start]);
      stop = start + 1;
      continue;
    }
    const next = points.findIndex((p, i) => i > start && gapOf(p) !== gap);
    stop = next === -1 ? points.length : next;
    const span = (points[stop - 1]?.end ?? first.time) - first.time;
    shown.push(
      <div
        key={`gap-${first.time}`}
        className={"missing" + (first.expiredBefore ? " chart-expired" : "")}
        aria-hidden="true"
        style={{ flexGrow: timed ? span : stop - start }}
      >
        {buckets.slice(start, stop)}
        {gap.label && <b className="missing-label">{gap.label}</b>}
      </div>,
    );
  }
  return shown;
}

interface SelectionSnapshot {
  kind: "drag" | "key";
  anchor: number;
  range: TimeSpan;
  points: readonly ChartPoint[];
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
  firstReading,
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
  /** When the oldest reading in the store is from: a gap at the start that reaches back before it is "No data yet". */
  firstReading?: number;
}>) {
  const thresholdId = useId();
  const [hover, setHover] = useState<number | null>(null);
  const [selection, setSelection] = useState<SelectionSnapshot | null>(null);
  const touchStart = useRef(0);
  const selectable = !!zoom;
  const activeSelection = selectable ? selection : null;
  const activePoints = markBeforeData(activeSelection?.points ?? points, firstReading);
  const activeRange = activeSelection?.range ?? zoom?.range;
  const dataMax = Math.max(peak ?? 1, ...activePoints.map((p) => p.total ?? 0));
  const showThreshold =
    !mini &&
    threshold !== undefined &&
    threshold.value > 0 &&
    dataMax > 0 &&
    threshold.value <= dataMax * 3;
  const max = showThreshold ? Math.max(dataMax, threshold.value) : dataMax;
  const first = activePoints[0];
  if (!first) return <p>Data unavailable</p>;
  if (mini) return <MiniChartBars points={activePoints} summary={summary} peak={max} />;

  const effectiveHover = hover === null ? null : Math.min(activePoints.length - 1, hover);
  const anchor = activeSelection?.anchor ?? null;
  const point = effectiveHover === null ? undefined : activePoints[effectiveHover];
  const lo = anchor !== null && effectiveHover !== null ? Math.min(anchor, effectiveHover) : -1;
  const hi = anchor !== null && effectiveHover !== null ? Math.max(anchor, effectiveHover) : -1;
  const emptyText = empty ?? (unit === "Changes" ? "No record changes" : "No queries recorded");
  const indexAt = (e: React.PointerEvent<HTMLDivElement>) => pointIndexAt(e, activePoints);
  function cancel() {
    setSelection(null);
    setHover(null);
  }
  function selectRange(pts: readonly ChartPoint[], range: TimeSpan | undefined, a: number, b: number) {
    if (!zoom) return;
    const span = resolveZoomSpan(pts, range, zoom.range, a, b);
    if (span) zoom.select(span);
    cancel();
  }
  function handleKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    const i = effectiveHover ?? 0;
    if (selectable && (e.key === "Enter" || e.key === " ")) {
      selectRange(activePoints, activeRange, anchor ?? i, i);
    } else if (e.key === "Escape") {
      cancel();
    } else if (e.shiftKey && zoom) {
      // Snapshot the starting points and range so Follow ticks cannot drop an in-progress keyboard selection.
      const basePoints = activeSelection?.kind === "key" ? activeSelection.points : points;
      const baseIndex = Math.min(basePoints.length - 1, i);
      const next = nextChartIndex(e.key, baseIndex, basePoints.length);
      if (next === null) return;
      if (activeSelection?.kind !== "key") {
        setSelection({ kind: "key", anchor: baseIndex, range: zoom.range, points });
      }
      setHover(next);
    } else {
      const keyIndex = Math.min(points.length - 1, i);
      const next = nextChartIndex(e.key, keyIndex, points.length);
      if (next === null) return;
      setSelection(null);
      setHover(next);
    }
    e.preventDefault();
    e.stopPropagation();
  }
  const buckets = activePoints.map((p, i) => {
    const marked = i === effectiveHover || (lo >= 0 && i >= lo && i <= hi);
    return (
      <div
        key={`${p.time}-${p.end ?? ""}`}
        className={"bucket" + (marked ? " marked" : "")}
        style={isTimed(first) && p.end !== undefined ? { flexGrow: p.end - p.time } : undefined}
      >
        <BarStack peak={max} values={p.parts} />
      </div>
    );
  });
  const valueText =
    (selectable && lo >= 0 && hi > lo
      ? describeSelection(activePoints, activeRange, zoom.range, lo, hi)
      : undefined) ?? describeChartPoint(point ?? first, unit);
  return (
    <div
      className={"bars " + className}
      role="slider"
      aria-label={summary}
      aria-valuemin={1}
      aria-valuemax={activePoints.length}
      aria-valuenow={(effectiveHover ?? 0) + 1}
      aria-valuetext={valueText}
      aria-describedby={showThreshold ? thresholdId : undefined}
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
        const idx = indexAt(e);
        if (e.pointerType === "touch") {
          touchStart.current = e.clientX;
          e.currentTarget.focus({ preventScroll: true });
        }
        setHover(idx);
        if (zoom) {
          e.currentTarget.setPointerCapture(e.pointerId);
          // Snapshot the pointer-down points and range so Follow ticks cannot shift an in-progress drag.
          setSelection({ kind: "drag", anchor: idx, range: activeRange ?? zoom.range, points: activePoints });
        } else {
          setSelection(null);
        }
      }}
      onPointerCancel={cancel}
      onLostPointerCapture={() => setSelection((cur) => (cur?.kind === "drag" ? null : cur))}
      onPointerUp={(e) => {
        if (activeSelection?.kind !== "drag" || !e.isPrimary) return;
        const idx = indexAt(e);
        if (e.pointerType === "touch" && Math.abs(e.clientX - touchStart.current) < 8) {
          setSelection(null);
          setHover(idx);
        } else {
          selectRange(activeSelection.points, activeSelection.range, activeSelection.anchor, idx);
        }
      }}
      onBlur={cancel}
      onKeyDown={handleKeyDown}
    >
      <ChartBuckets points={activePoints} buckets={buckets} />
      {showThreshold && (
        <>
          <div
            className={"chart-threshold " + (threshold.tone ?? "amber")}
            style={{ bottom: `min(calc(100% - 1.5px), ${Math.min(100, (threshold.value / max) * 100)}%)` }}
            title={threshold.label}
            aria-hidden="true"
          />
          <span id={thresholdId} className="sr">
            {threshold.label}
          </span>
        </>
      )}
      {!point && activePoints.every((p) => !isMissingPoint(p) && (p.total === 0 || p.total === null)) && (
        <small className="chart-empty">{emptyText}</small>
      )}
      {point && effectiveHover !== null && (
        <ChartTooltip
          points={activePoints}
          point={point}
          hover={effectiveHover}
          lo={lo}
          hi={hi}
          range={activeRange}
          currentBounds={zoom?.range}
          unit={unit}
        />
      )}
    </div>
  );
}

const signed = (sign: string, count: number) => (count ? sign + fmt(count) : "0");

export interface ChangeSeriesPoint extends Pick<ChartPoint, "time" | "end" | "expiredBefore" | "beforeData" | "note"> {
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
    return { time: s.time, end, total: null, parts: [], missing: true, expiredBefore: s.expiredBefore, beforeData: s.beforeData, note: s.note };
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
  firstReading,
}: Readonly<{
  series: readonly ChangeSeriesPoint[];
  label: string;
  range?: TimeSpan;
  firstReading?: number;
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
            <strong>{name === "Added" ? signed("+", added) : signed("−", removed)}</strong>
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
        firstReading={firstReading}
        points={series.map((s, i) =>
          buildChangePoint(s, s.end ?? (range ? (series[i + 1]?.time ?? range.to) : undefined), showAdded, showRemoved),
        )}
      />
    </>
  );
}
