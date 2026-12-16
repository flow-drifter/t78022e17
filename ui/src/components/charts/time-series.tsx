import * as React from "react";
import { Area, AreaChart, CartesianGrid, Line, LineChart, ReferenceArea, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { ChartLine } from "@/api/types";
import { formatCompact } from "@/lib/format";
import { escapeControl } from "@/lib/text";
import { formatInstant, spanText, zoneLabel, type Resolved, type Zone } from "@/lib/time-range";
import { BOUNDARY_DASH, BoundaryLegend, type Boundary } from "./boundaries";
import { CHART_COLORS, hasData, lineKey, renderedAttr, toRows } from "./series";

export interface SeriesSpec {
  /** Which line(s) this spec draws. */
  match: (l: ChartLine) => boolean;
  label?: string | ((l: ChartLine) => string);
  /**
   * The series' colour, by what it is and not by its position: a decision keeps its colour
   * whichever other decisions the range holds (`DECISION_COLOR`).
   */
  color?: string | ((l: ChartLine) => string | undefined);
}

/** A decision's colour in every chart: the same one whether or not the others occur. */
export const DECISION_COLOR: Record<string, string> = {
  allow: "var(--chart-3)",
  block: "var(--chart-2)",
  rewrite: "var(--chart-5)",
  refused: "var(--chart-4)",
  servfail: "var(--chart-6)",
};

/** Each series also differs by its stroke, so a chart reads without colour (DESIGN §8). */
const DASHES = [undefined, "6 3", "2 3", "8 3 2 3", "1 4", "10 4"];

/** A sample's time on the axis: the time of day, with the day when the chart spans several. */
function timeTick(t: number, spanS: number, zone: Zone) {
  const text = formatInstant(new Date(t * 1000), zone);
  return spanS > 2 * 86400 ? `${text.slice(5, 10)} ${text.slice(11, 13)}h` : text.slice(11, 16);
}

/** The step between samples: what one point covers. */
function bucketSeconds(rows: { t: number }[]): number | null {
  let step: number | null = null;
  for (let i = 1; i < rows.length; i++) {
    const cur = rows[i];
    const prev = rows[i - 1];
    if (!cur || !prev) continue;
    const d = cur.t - prev.t;
    if (d > 0 && (step === null || d < step)) step = d;
  }
  return step;
}

/**
 * A time-series chart of metric lines (core.md §10 Charts): a gap (null) is drawn as a gap,
 * never a zero. Labels from outside core (edge names, label values) are shown as text.
 *
 * With `interval` the time axis is the page's interval, not the extent of the data, so charts on
 * one page line up and missing history shows as empty space (DESIGN §6.1). Times are in `zone`.
 * With `onSelectSpan`, dragging across the chart picks that span. The same figures are under the
 * chart as a table, for a screen reader and for anyone who wants the numbers.
 */
export function TimeSeriesChart({
  lines,
  specs,
  kind = "line",
  height = 220,
  format = formatCompact,
  ariaLabel,
  refLines,
  boundaries = [],
  interval,
  zone = "local",
  onSelectSpan,
  selectHint = "Drag across the chart to look at that span.",
}: {
  /** Alert boundaries, limits and targets, drawn as labelled lines and listed under the chart (DESIGN §6.7). */
  boundaries?: Boundary[];
  lines: ChartLine[];
  /** Horizontal limits drawn across the chart (e.g. the unit's MemoryHigh and MemoryMax). */
  refLines?: { y: number; label: string }[];
  specs?: SeriesSpec[];
  /** `bars`: stacked counts, each as wide as the step it covers. */
  kind?: "line" | "area" | "stacked" | "bars";
  height?: number;
  format?: (v: number) => string;
  ariaLabel: string;
  /** The interval the page shows: the time axis runs over exactly this. */
  interval?: Resolved;
  zone?: Zone;
  /** Called with the span dragged across the chart. */
  onSelectSpan?: (from: Date, to: Date) => void;
  selectHint?: string;
}) {
  const drawn = React.useMemo(() => {
    const out: { key: string; label: string; color: string; dash: string | undefined; line: ChartLine }[] = [];
    let ci = 0;
    const push = (l: ChartLine, label: string, color: string | undefined) => {
      const i = out.length;
      out.push({ key: lineKey(l), label: escapeControl(label), color: color ?? CHART_COLORS[ci++ % CHART_COLORS.length] ?? "var(--chart-1)", dash: DASHES[i % DASHES.length], line: l });
    };
    if (specs) {
      for (const s of specs) {
        for (const l of lines.filter(s.match)) {
          push(l, typeof s.label === "function" ? s.label(l) : (s.label ?? lineKey(l)), typeof s.color === "function" ? s.color(l) : s.color);
        }
      }
    } else {
      for (const l of lines) push(l, lineKey(l), undefined);
    }
    return out;
  }, [lines, specs]);
  const rows = React.useMemo(() => toRows(drawn.map((d) => d.line)), [drawn]);
  // A stacked series that is zero throughout would be drawn along the top of the series under it
  // and read as their line: it gets no mark, and the legend says it has none in the window.
  const flat = React.useMemo(() => new Set(kind === "stacked" || kind === "bars" ? drawn.filter((d) => rows.every((r) => !(r as Record<string, unknown>)[d.key])).map((d) => d.key) : []), [kind, drawn, rows]);
  const [drag, setDrag] = React.useState<{ a: number; b: number } | null>(null);
  if (!hasData(drawn.map((d) => d.line))) {
    return (
      <div className="flex items-center justify-center rounded-md border border-dashed text-small text-muted-foreground" style={{ height }}>
        No data in this window.
      </div>
    );
  }
  const domain: [number, number] | ["dataMin", "dataMax"] = interval ? [interval.from.getTime() / 1000, interval.to.getTime() / 1000] : ["dataMin", "dataMax"];
  const firstRow = rows[0];
  const lastRow = rows[rows.length - 1];
  const span = interval ? (interval.to.getTime() - interval.from.getTime()) / 1000 : firstRow && lastRow && rows.length > 1 ? lastRow.t - firstRow.t : 3600;
  const bucket = bucketSeconds(rows);
  const bars = kind === "bars";
  // A bar is drawn from its sample to the next one: the last needs an end.
  const data = bars && lastRow && bucket !== null ? [...rows, { ...lastRow, t: lastRow.t + bucket }] : rows;
  const at = (e: { activeLabel?: string | number } | null | undefined) => (e?.activeLabel === undefined ? null : Number(e.activeLabel));
  const select = onSelectSpan
    ? {
        onMouseDown: (e: { activeLabel?: string | number }) => {
          const t = at(e);
          if (t !== null) setDrag({ a: t, b: t });
        },
        onMouseMove: (e: { activeLabel?: string | number }) => {
          const t = at(e);
          if (drag && t !== null) setDrag({ a: drag.a, b: t });
        },
        onMouseUp: () => {
          if (drag && drag.a !== drag.b) {
            const [lo, hi] = [Math.min(drag.a, drag.b), Math.max(drag.a, drag.b)];
            // A sample at `hi` covers the bucket that starts there: the span includes it.
            onSelectSpan(new Date(lo * 1000), new Date((hi + (bucket ?? 0)) * 1000));
          }
          setDrag(null);
        },
        onMouseLeave: () => setDrag(null),
      }
    : {};
  const fillOf = (key: string) => {
    if (flat.has(key)) return 0;
    return bars ? 0.85 : 0.3;
  };
  const common = (
    <>
      <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
      <XAxis
        dataKey="t"
        type="number"
        domain={domain}
        allowDataOverflow={!!interval}
        scale="time"
        tickFormatter={(t: number) => timeTick(t, span, zone)}
        tick={{ fontSize: "var(--text-caption)", fill: "var(--muted-foreground)" }}
        stroke="var(--border)"
        minTickGap={40}
      />
      <YAxis allowDecimals={!bars} tickFormatter={(v: number) => format(v)} tick={{ fontSize: "var(--text-caption)", fill: "var(--muted-foreground)" }} stroke="var(--border)" width={56} />
      <Tooltip
        labelFormatter={(t) => formatInstant(new Date(Number(t) * 1000), zone)}
        formatter={(v, name) => [v === undefined ? "—" : format(Number(v)), name]}
        contentStyle={{ background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 6, fontSize: "var(--text-caption)", color: "var(--popover-foreground)" }}
      />
      {refLines?.map((r) => (
        <ReferenceLine key={r.label} y={r.y} stroke="var(--destructive)" strokeDasharray="4 4" label={{ value: r.label, fontSize: "var(--text-caption)", fill: "var(--muted-foreground)", position: "insideTopRight" }} />
      ))}
      {boundaries.map((b) => (
        <ReferenceLine
          key={`${b.kind}:${b.label}`}
          y={b.value}
          stroke="var(--chart-boundary)"
          strokeWidth={1.5}
          strokeDasharray={BOUNDARY_DASH[b.kind]}
          ifOverflow="extendDomain"
          label={{ value: b.label, fontSize: "var(--text-caption)", fill: "var(--muted-foreground)", position: "insideTopRight" }}
        />
      ))}
      {drag && drag.a !== drag.b && <ReferenceArea x1={Math.min(drag.a, drag.b)} x2={Math.max(drag.a, drag.b)} fill="var(--primary)" fillOpacity={0.15} stroke="var(--primary)" />}
    </>
  );
  return (
    <figure className="min-w-0" data-slot="chart">
      <div role="img" aria-label={ariaLabel} style={{ height }} className={onSelectSpan ? "w-full min-w-0 cursor-crosshair select-none" : "w-full min-w-0"} data-rendered={renderedAttr(drawn.map((d) => d.line))}>
        <ResponsiveContainer width="100%" height="100%">
          {kind === "line" ? (
            <LineChart data={rows} margin={{ top: 5, right: 10, bottom: 0, left: 0 }} {...select}>
              {common}
              {drawn.map((d) => (
                <Line key={d.key} dataKey={d.key} name={d.label} stroke={d.color} strokeDasharray={d.dash} dot={false} strokeWidth={1.75} connectNulls={false} isAnimationActive={false} />
              ))}
            </LineChart>
          ) : (
            <AreaChart data={data} margin={{ top: 5, right: 10, bottom: 0, left: 0 }} {...select}>
              {common}
              {drawn.map((d) => (
                <Area
                  key={d.key}
                  dataKey={d.key}
                  name={d.label}
                  type={bars ? "stepAfter" : "linear"}
                  stroke={bars || flat.has(d.key) ? "none" : d.color}
                  strokeWidth={1.75}
                  strokeDasharray={d.dash}
                  fill={d.color}
                  fillOpacity={fillOf(d.key)}
                  stackId={kind === "area" ? undefined : "s"}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              ))}
            </AreaChart>
          )}
        </ResponsiveContainer>
      </div>
      {drawn.length > 1 && (
        <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-caption" data-slot="chart-legend" aria-label="Series">
          {drawn.map((d) => (
            <li key={d.key} className={flat.has(d.key) ? "flex items-center gap-1.5 text-muted-foreground" : "flex items-center gap-1.5"}>
              <svg width="22" height="8" aria-hidden className="shrink-0">
                <line x1="0" y1="4" x2="22" y2="4" stroke={d.color} strokeWidth="2.5" strokeDasharray={bars ? undefined : d.dash} />
              </svg>
              {d.label}
              {flat.has(d.key) && " (none)"}
            </li>
          ))}
        </ul>
      )}
      <BoundaryLegend boundaries={boundaries} format={format} />
      <figcaption className="mt-1.5 text-caption text-muted-foreground" data-slot="chart-caption">
        {bucket !== null && `Each ${bars ? "bar" : "point"} covers ${spanText(bucket)}. `}Times in {zoneLabel(zone, interval?.to)}.{onSelectSpan ? ` ${selectHint}` : ""}
      </figcaption>
      <details className="mt-1 text-caption" data-slot="chart-table">
        <summary className="w-fit cursor-pointer text-muted-foreground hover:text-foreground">Show these figures as a table</summary>
        <div className="mt-1 max-h-64 overflow-auto rounded-md border">
          <table className="w-full text-left tabular-nums">
            <caption className="sr-only">{ariaLabel}</caption>
            <thead className="sticky top-0 bg-muted">
              <tr>
                <th scope="col" className="px-2 py-1 font-medium">
                  Time
                </th>
                {drawn.map((d) => (
                  <th key={d.key} scope="col" className="px-2 py-1 text-right font-medium">
                    {d.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.t} className="border-t">
                  <th scope="row" className="px-2 py-1 font-normal whitespace-nowrap">
                    {formatInstant(new Date(r.t * 1000), zone)}
                  </th>
                  {drawn.map((d) => {
                    const v = (r as unknown as Record<string, number | null | undefined>)[d.key];
                    return (
                      <td key={d.key} className="px-2 py-1 text-right">
                        {v === null || v === undefined ? "no data" : format(v)}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}
