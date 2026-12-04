import type { ChartLine } from "@/api/types";
import type { DerivedLine } from "@/components/charts/series";

// What an edge's charts derive from the series core records. (Also used by the System page.)

function stepOf(l: ChartLine): number {
  const p = l.points;
  const p0 = p[0];
  const p1 = p[1];
  return p0 && p1 ? p1[0] - p0[0] : 30;
}

/** A CPU counter (ms per step) as a percentage of one core. */
export function cpuPercent(lines: ChartLine[]): ChartLine[] {
  return lines.map((l) => {
    const step = stepOf(l);
    return { ...l, points: l.points.map(([t, v]) => [t, v === null ? null : (v / (step * 1000)) * 100]) };
  });
}

/** A share (0 to 1, `host_cpu_busy_ratio`) as a percentage. */
export function ratioPercent(lines: ChartLine[]): ChartLine[] {
  return lines.map((l) => ({ ...l, points: l.points.map(([t, v]) => [t, v === null ? null : v * 100]) }));
}

/** `ts − spool.oldest_ts` per step, in seconds; an empty spool (no oldest record) is a gap. */
export function spoolAge(lines: ChartLine[]): DerivedLine[] {
  return lines
    .filter((l) => l.name === "spool.oldest_ts")
    .map((l) => ({
      ...l,
      name: "spool age",
      sources: [l.name],
      points: l.points.map(([t, v]) => {
        if (v === null || v <= 0) return [t, null];
        const oldest = v > 1e11 ? v / 1000 : v;
        return [t, Math.max(0, t - oldest)];
      }),
    }));
}

/** Firewall set fill: `fw.entries ÷ fw.max` per step. */
export function firewallFill(lines: ChartLine[]): DerivedLine[] {
  const entries = lines.find((l) => l.name === "fw.entries");
  const max = lines.find((l) => l.name === "fw.max");
  if (!entries || !max) return [];
  const maxBy = new Map(max.points.map(([t, v]) => [t, v]));
  return [
    {
      ...entries,
      name: "fill",
      sources: [entries.name, max.name],
      points: entries.points.map(([t, v]) => {
        const m = maxBy.get(t);
        return [t, v === null || !m ? null : v / m];
      }),
    },
  ];
}

/** Label for a host swap backing (`disk` or `zram`), used by edge and core swap charts. */
export const SWAP_BACKING: Record<string, string> = {
  disk: "disk",
  zram: "zram",
};

export function swapBackingLabel(l: ChartLine, metric: "used" | "size"): string {
  const backing = SWAP_BACKING[l.labels.backing ?? ""] ?? l.labels.backing ?? "unknown";
  return `${backing} ${metric}`;
}
