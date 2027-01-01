// Metric charts, retention coverage, and background queues.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import type { Chart } from "../types";
import { qk } from "./keys";

/** Explicit half-open `[from, to)` RFC 3339 time range for Core metrics and queues. */
export interface MetricsTimeRange {
  from: string;
  to: string;
}

/**
 * Asks for a chart's series (`GET /api/ui/v1/metrics`) over an explicit `[from, to)` range.
 */
export async function fetchChartRange(
  series: readonly string[],
  range: MetricsTimeRange,
  edge: string,
  signal?: AbortSignal,
): Promise<Chart> {
  return unwrap(
    client.GET("/api/ui/v1/metrics", { params: { query: { series: series.join(","), from: range.from, to: range.to, edge } }, signal }),
  );
}

/**
 * One chart's series over an explicit `[from, to)` range. Keeps previous data only when asked
 * (e.g. while a live preset window ticks forward); errors always surface immediately.
 */
export function useMetricsRange(
  series: readonly string[],
  range: MetricsTimeRange,
  edge: string,
  opts: { enabled?: boolean; refetchInterval?: number; keepPrevious?: boolean } = {},
) {
  const { from, to } = range;
  return useQuery({
    queryKey: qk.metricsRange(series, from, to, edge),
    queryFn: ({ signal }) => fetchChartRange(series, { from, to }, edge, signal),
    enabled: (opts.enabled ?? true) && series.length > 0,
    refetchInterval: opts.refetchInterval,
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}

/** Retention coverage across Core's time-scoped stores (`GET /api/ui/v1/coverage`). */
export function useCoverage(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.coverage,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/coverage", { signal })),
    enabled: opts.enabled ?? true,
    staleTime: 60_000,
    // A Core that has just started has nothing yet. Ask again until it has.
    refetchInterval: ({ state: { data } }) =>
      data && !(data.metrics.retained_from && data.query_logs.retained_from) ? 60_000 : false,
  });
}

/**
 * From when on Core can have had metrics, in ms: since its oldest one or, where older ones have expired, since its
 * query log began. Metrics are kept as long as that.
 */
export function useFirstReading(): number | undefined {
  const coverage = useCoverage().data;
  const oldest = coverage?.metrics.retained_from;
  if (!oldest) return undefined;
  const began = coverage.logs_began ?? oldest;
  return Math.min(Date.parse(oldest), Date.parse(began));
}

/** Background queue status and windowed drop counts (`GET /api/ui/v1/queues`) over `[from, to)`. */
export function useQueues(
  range: MetricsTimeRange,
  opts: { enabled?: boolean; refetchInterval?: number; keepPrevious?: boolean } = {},
) {
  return useQuery({
    queryKey: qk.queues(range.from, range.to),
    queryFn: ({ signal }) =>
      unwrap(
        client.GET("/api/ui/v1/queues", {
          params: { query: { from: range.from, to: range.to } },
          signal,
        }),
      ),
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
    refetchIntervalInBackground: false,
    placeholderData: opts.keepPrevious ? keepPreviousData : undefined,
  });
}
