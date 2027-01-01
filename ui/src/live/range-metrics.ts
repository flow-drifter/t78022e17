import { useMemo } from "react";
import { retainedFromOf } from "@/api/errors";
import { useCoverage, useMetricsRange } from "@/api/queries/metrics";
import { metricsRangeParams } from "@/features/status/metrics";
import { expiredChartPoints, markBeforeLog } from "../../console/charts";
import type { TimeSpan } from "../../console/time-span";
import { useLastRead } from "./read-note";

/** A card's metrics, with the steps of its range that have expired. */
export function useRangeMetrics(series: readonly string[], range: TimeSpan) {
  const rangeParams = useMemo(() => metricsRangeParams(range), [range]);
  const metricsQuery = useMetricsRange(series, rangeParams, "all", { keepPrevious: Boolean(range.hours) });
  const { data, error } = useLastRead(metricsQuery, range);
  // A previous clipped response belongs to the old window, including its cutoff.
  const chart = metricsQuery.isPlaceholderData && data?.range.clipped ? undefined : data;
  const clippedFrom = chart?.range.clipped ? chart.range.retained_from : null;
  const cutoff = error ? retainedFromOf(error) : clippedFrom;
  // Metrics are kept as long as query logs, so nothing expired from before those began.
  const logsBegan = useCoverage().data?.logs_began;
  const expired = useMemo(
    () => markBeforeLog(expiredChartPoints(range, cutoff, chart?.step_s), logsBegan),
    [range, cutoff, chart?.step_s, logsBegan],
  );
  return { metricsQuery, chart, error, expired };
}
