// Metric charts.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { client, unwrap } from "../http";
import { ApiError, isNotAvailable } from "../errors";
import { isNotBuiltSeries, unknownSeriesOf } from "../availability";
import type { Chart, Window } from "../types";
import { qk } from "./keys";

/** A chart, and the series asked for that this core doesn't record yet. */
export type ChartData = Chart & { unavailable: string[] };

/**
 * Asks for a chart's series (api.md §7 `GET metrics`) in one call. When core answers
 * `422 unknown series` for a series core.md §10 names but this core doesn't record yet
 * (api/availability.ts), that series is left out and the rest asked for again, so one such series
 * doesn't blank the chart; only when none is left is the chart "not available yet". Any other
 * unknown series is an error.
 */
export async function fetchChart(series: string[], window: Window, edge: string, signal?: AbortSignal): Promise<ChartData> {
  let ask = [...series];
  const unavailable: string[] = [];
  for (;;) {
    try {
      const chart = (await unwrap(
        client.GET("/api/ui/v1/metrics", { params: { query: { series: ask.join(","), window, edge } }, signal }),
      )) as Chart;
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

/** One chart's series over a window; each chart asks separately. */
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
    retry: (count, e) => !isNotAvailable(e) && count < 2,
  });
}
