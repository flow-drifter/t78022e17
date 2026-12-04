import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useEdges, useSettings } from "@/api/queries";
import { parseDuration } from "@/lib/format";
import { cn } from "@/lib/utils";
import { escapeControl } from "@/lib/text";

/** The scope every investigation page shares besides its time range: one edge, or all of them. */
export function EdgeSelector({ value, onChange, allowEach, className }: Readonly<{ value: string; onChange: (e: string) => void; allowEach?: boolean; className?: string }>) {
  const edges = useEdges();
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger size="sm" aria-label="Edge" className={cn("w-52 min-w-0", className)}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="all">All edges</SelectItem>
        {allowEach && <SelectItem value="each">Each edge (one line each)</SelectItem>}
        {(edges.data ?? []).map((e) => (
          <SelectItem key={e.id} value={e.id ?? ""}>
            {escapeControl(e.name || e.id || "")}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

/** What a page reads its history from. The two are kept for different lengths of time (#123). */
export type HistorySource = "logs" | "metrics";

export interface Retention {
  source: HistorySource;
  /** What it is called in a sentence: "the query log", "metrics". */
  what: string;
  /** Seconds kept; null while the settings are unread. */
  seconds: number | null;
}

const WHAT: Record<HistorySource, string> = { logs: "the query log", metrics: "metrics" };

/** How long each of the sources a page reads is kept, from core's settings. Never merged into one figure. */
export function useRetention(sources: readonly HistorySource[]): Retention[] {
  const s = useSettings();
  const r = s.data?.settings.retention;
  return sources.map((source) => ({
    source,
    what: WHAT[source],
    seconds: r ? (parseDuration(source === "logs" ? r.query_logs : r.metrics) ?? null) : null,
  }));
}
