// Metric charts, retention coverage, and background queues.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import { ApiError, isNotAvailable } from "../errors";
import { isNotBuiltSeries, unknownSeriesOf } from "../availability";
import type { components } from "../schema";
import type { Chart, Window } from "../types";
import { qk } from "./keys";

/** Explicit half-open `[from, to)` RFC 3339 time range for Core metrics and queues. */
export interface MetricsTimeRange {
  from: string;
  to: string;
}

export type CoverageView = components["schemas"]["Coverage"];
export type QueueRowView = components["schemas"]["QueueRow"];

/** A chart, and the series asked for that this core doesn't record yet. */
export type ChartData = Chart & { unavailable: string[] };

async function fetchMetricsWithUnavailable(
  series: readonly string[],
  queryOf: (seriesParam: string) => { series: string; window?: Window; from?: string; to?: string; edge: string },
  signal?: AbortSignal,
): Promise<ChartData> {
  let ask = [...series];
  const unavailable: string[] = [];
  for (;;) {
    try {
      const chart = await unwrap(
        client.GET("/api/ui/v1/metrics", { params: { query: queryOf(ask.join(",")) }, signal }),
      );
      return { ...chart, unavailable };
    } catch (e) {
      const name = e instanceof ApiError && e.status === 422 ? unknownSeriesOf(e.message) : null;
      if (name === null || !isNotBuiltSeries(name) || !ask.includes(name)) throw e;
      unavailable.push(name);
      ask = ask.filter((s) => s !== name);
      if (ask.length === 0) throw e;
    }
  }
}

/**
 * Asks for a chart's series (`GET /api/ui/v1/metrics`) over a preset window.
 */
export async function fetchChart(series: string[], window: Window, edge: string, signal?: AbortSignal): Promise<ChartData> {
  return fetchMetricsWithUnavailable(series, (seriesParam) => ({ series: seriesParam, window, edge }), signal);
}

/**
 * Asks for a chart's series (`GET /api/ui/v1/metrics`) over an explicit `[from, to)` range.
 */
export async function fetchChartRange(
  series: readonly string[],
  range: MetricsTimeRange,
  edge: string,
  signal?: AbortSignal,
): Promise<ChartData> {
  return fetchMetricsWithUnavailable(
    series,
    (seriesParam) => ({ series: seriesParam, from: range.from, to: range.to, edge }),
    signal,
  );
}

function shouldRetryTelemetry(count: number, e: unknown): boolean {
  if (isNotAvailable(e)) return false;
  if (e instanceof ApiError && (e.status === 400 || e.status === 422)) return false;
  return count < 2;
}

/** One chart's series over a preset window; each chart asks separately. */
export function useMetrics(
  series: string[],
  window: Window,
  edge: string,
  opts: { enabled?: boolean; refetchInterval?: number } = {},
) {
  return useQuery({
    queryKey: qk.metrics(series, window, edge),
    queryFn: ({ signal }) => fetchChart(series, window, edge, signal),
    enabled: (opts.enabled ?? true) && series.length > 0,
    refetchInterval: opts.refetchInterval,
    placeholderData: keepPreviousData,
    retry: shouldRetryTelemetry,
  });
}

/** One chart's series over an explicit `[from, to)` range. Does not mask 422 refusals with previous-range data. */
export function useMetricsRange(
  series: readonly string[],
  range: MetricsTimeRange,
  edge: string,
  opts: { enabled?: boolean; refetchInterval?: number } = {},
) {
  const { from, to } = range;
  return useQuery({
    queryKey: qk.metricsRange(series, from, to, edge),
    queryFn: ({ signal }) => fetchChartRange(series, { from, to }, edge, signal),
    enabled: (opts.enabled ?? true) && series.length > 0,
    refetchInterval: opts.refetchInterval,
    retry: shouldRetryTelemetry,
  });
}

/** Retention coverage across Core's time-scoped stores (`GET /api/ui/v1/coverage`). */
export function useCoverage(opts: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.coverage,
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/coverage", { signal })),
    enabled: opts.enabled ?? true,
    staleTime: 60_000,
  });
}

/** Background queue status and windowed drop counts (`GET /api/ui/v1/queues`) over `[from, to)`. */
export function useQueues(
  range: MetricsTimeRange,
  opts: { enabled?: boolean; refetchInterval?: number } = {},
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
    retry: shouldRetryTelemetry,
  });
}
