import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { errorMessage } from "@/api/errors";
import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A displayed figure and how far it can be trusted (DESIGN §6.6; #123, #130). Missing, stale,
 * partial and unavailable data are never drawn as zero, and a real zero is never drawn as
 * missing.
 */
export type DataValue<T = number> =
  | { state: "ok"; value: T }
  | { state: "loading" }
  /** Nothing has been recorded yet (a new feed, an edge that never reported). */
  | { state: "no_data"; why?: string }
  /** It was recorded and is past its retention. */
  | { state: "not_retained"; why?: string }
  /** The last known value, older than it should be. */
  | { state: "stale"; value: T; ageS: number }
  /** A known limit cut the result: the real figure is at least this. */
  | { state: "partial"; value: T; why: string }
  /** The source failed. */
  | { state: "unavailable"; why: string };

export const ok = <T,>(value: T): DataValue<T> => ({ state: "ok", value });

/** A query's figure: loading, unavailable with the error, or what `pick` makes of its data. */
export function fromQuery<D, T>(q: { data: D | undefined; isPending: boolean; error: unknown }, pick: (d: D) => DataValue<T>): DataValue<T> {
  if (q.data !== undefined) return pick(q.data);
  if (q.isPending) return { state: "loading" };
  return { state: "unavailable", why: errorMessage(q.error) };
}

/** Whether the figure may be used in arithmetic or a health statement. */
export function known<T>(v: DataValue<T>): v is { state: "ok"; value: T } {
  return v.state === "ok";
}

function age(s: number): string {
  if (s < 90) return `${Math.round(s)} s old`;
  if (s < 5400) return `${Math.round(s / 60)} min old`;
  if (s < 129_600) return `${Math.round(s / 3600)} h old`;
  return `${Math.round(s / 86_400)} d old`;
}

/** The words for a figure that is not a plain value. */
export function dataWords<T>(v: DataValue<T>, format: (value: T) => string): { text: string; note?: string } {
  switch (v.state) {
    case "ok":
      return { text: format(v.value) };
    case "loading":
      return { text: "…", note: "Loading" };
    case "no_data":
      return { text: "No data yet", note: v.why };
    case "not_retained":
      return { text: "Not retained", note: v.why };
    case "stale":
      return { text: `${format(v.value)} · ${age(v.ageS)}`, note: "This value has not been refreshed when it should have been." };
    case "partial":
      return { text: `at least ${format(v.value)}`, note: v.why };
    case "unavailable":
      return { text: "Unavailable", note: v.why };
  }
}

/** A figure with its state in words; the reason on hover and focus. */
export function Value<T = number>({
  value,
  format = (x: T) => (typeof x === "number" ? formatNumber(x) : String(x)),
  className,
}: {
  value: DataValue<T>;
  format?: (value: T) => string;
  className?: string;
}) {
  if (value.state === "loading") return <Skeleton className={cn("inline-block h-[1em] w-10 align-middle", className)} aria-label="Loading" />;
  const { text, note } = dataWords(value, format);
  const muted = value.state !== "ok";
  const body = (
    <span data-state={value.state} tabIndex={note ? 0 : undefined} className={cn(muted && value.state !== "stale" && value.state !== "partial" && "text-muted-foreground", className)}>
      {text}
    </span>
  );
  if (!note) return body;
  return (
    <Tooltip>
      <TooltipTrigger asChild>{body}</TooltipTrigger>
      <TooltipContent className="max-w-xs">{note}</TooltipContent>
    </Tooltip>
  );
}
