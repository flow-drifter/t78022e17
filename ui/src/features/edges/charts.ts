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

const FW_SET_ORDER = ["picket4", "picket6", "picket-g4", "picket-g6"] as const;

/** Label for a timed firewall set (`fw.entries` / `fw.max`'s `set` label). */
export const FW_SET_LABELS: Record<string, string> = {
  picket4: "per-device IPv4",
  picket6: "per-device IPv6",
  "picket-g4": "shared IPv4",
  "picket-g6": "shared IPv6",
};

export function firewallSetLabel(l: ChartLine): string {
  const set = l.labels.set;
  return set ? (FW_SET_LABELS[set] ?? set) : "entries ÷ set size";
}

function fwSetRank(set: string | undefined): number {
  const i = FW_SET_ORDER.indexOf(set as (typeof FW_SET_ORDER)[number]);
  return i === -1 ? FW_SET_ORDER.length : i;
}

function fwPairKey(l: ChartLine): string {
  return `${l.edge ?? ""}\0${l.labels.set ?? ""}`;
}

/** Firewall set fill: `fw.entries ÷ fw.max` per step, one line per set. */
export function firewallFill(lines: ChartLine[]): DerivedLine[] {
  const maxByKey = new Map<string, ChartLine>();
  for (const l of lines) {
    if (l.name === "fw.max") maxByKey.set(fwPairKey(l), l);
  }
  return lines
    .filter((l) => l.name === "fw.entries")
    .sort((a, b) => fwSetRank(a.labels.set) - fwSetRank(b.labels.set) || (a.labels.set ?? "").localeCompare(b.labels.set ?? ""))
    .flatMap((entries): DerivedLine[] => {
      const max = maxByKey.get(fwPairKey(entries));
      if (!max) return [];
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
    });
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
