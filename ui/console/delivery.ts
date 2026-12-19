import type { Chart } from "../src/api/schema";

function sum(values: (number | null)[]) {
  let total = 0;
  for (const value of values) {
    if (value === null) return null;
    total += value;
  }
  return total;
}

function deliveryGap(points: { end: number; total: number | null }[], last: { end: number } | undefined, end: number) {
  if (!last) return "Data unavailable";
  if (last.end < end) return "Stale data";
  if (points.some((p) => p.total === null)) return "Incomplete data";
  return undefined;
}

// The 24-hour counter chart ends at the last completed step. A missing
// reading must leave a gap even if another gateway reported a zero.
export function delivery(chart: Pick<Chart, "step_s" | "series">, now: number) {
  const step = chart.step_s * 1000;
  const end = Math.floor(now / step) * step;
  const times = Array.from({ length: 86_400_000 / step }, (_, i) => end - 86_400_000 + i * step);
  const metrics = ["log_dropped", "logs.dropped"];
  const lines = chart.series
    .filter((line) => metrics.includes(line.name))
    .map((line) => {
      const readings = new Map(line.points);
      const counts = times.map((time) => readings.get(time / 1000) ?? null);
      return { line, counts, total: sum(counts) };
    });
  const missing = metrics.some((name) => !lines.some(({ line }) => line.name === name));
  const points = times.map((time, i) => {
    const total = missing ? null : sum(lines.map(({ counts }) => counts[i] ?? null));
    return { time, end: time + step, total };
  });
  const last = points.findLast((p) => p.total !== null);
  const gap = deliveryGap(points, last, end);
  const lost = sum(points.map((p) => p.total));
  return { points, lines, last, gap, lost };
}
