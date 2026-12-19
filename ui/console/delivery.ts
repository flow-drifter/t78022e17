import type { Chart } from "../src/api/schema";

function sum(values: (number | null)[]) {
  let total = 0;
  for (const value of values) {
    if (value === null) return null;
    total += value;
  }
  return total;
}

function deliveryGap(
  points: { end: number; total: number | null }[],
  last: { end: number } | undefined,
  end: number,
) {
  if (!last) return "Data unavailable";
  if (last.end < end) return "Stale data";
  if (points.some((p) => p.total === null)) return "Incomplete data";
  return undefined;
}

// Counter charts end at the last completed step. A missing reading must leave a gap even if
// another gateway reported a zero. Keep this module free of Vite-only imports so `verify.mjs`
// can import it directly under Node.
export function delivery(
  chart: Pick<Chart, "step_s" | "series">,
  now: number,
  intervals?: readonly { time: number; end: number }[],
) {
  const step = Math.max(1, chart.step_s) * 1000;
  let slots: readonly { time: number; end: number }[];
  if (intervals !== undefined) {
    slots = intervals;
  } else {
    const end = Math.floor(now / step) * step;
    slots = Array.from({ length: Math.max(1, Math.round(86_400_000 / step)) }, (_, i) => {
      const time = end - 86_400_000 + i * step;
      return { time, end: time + step };
    });
  }
  const end = slots.at(-1)?.end ?? Math.floor(now / step) * step;
  const times = slots.map((slot) => slot.time);
  const metrics = new Set(["log_dropped", "logs.dropped"]);
  const lines = chart.series
    .filter((line) => metrics.has(line.name))
    .map((line) => {
      const byTime = new Map(line.points);
      const values = times.map((time) => byTime.get(time / 1000) ?? null);
      return { line, values, total: sum(values) };
    });
  const points = slots.map(({ time, end: slotEnd }, i) => ({
    time,
    end: slotEnd,
    total: lines.length ? sum(lines.map((line) => line.values[i] ?? null)) : null,
  }));
  const last = points.findLast((point) => point.total !== null);
  const gap = deliveryGap(points, last, end);
  return { points, lines, last, gap, lost: gap ? null : sum(points.map((point) => point.total)) };
}
