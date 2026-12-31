import { useMemo, useState } from "react";
import { PLUGIN_PERFORMANCE_SERIES, buildEdgePerformance, buildPluginPerformance, chartIntervals } from "../src/features/status/metrics";
import type { Data, Session, TimeSpan } from "./model";
import { EdgePerformanceView, PluginPerformanceView } from "./resource-charts";

export { CorePerformance } from "./resource-charts";

export function EdgePerformance({
  edge,
  demo,
  range,
}: Readonly<{
  edge: Data["edges"][number];
  demo: Session;
  range: TimeSpan;
}>) {
  const [tail, setTail] = useState(false);
  const chart = useMemo(() => demo.performance(edge.id, range), [demo, edge.id, range]);
  const intervals = useMemo(
    () => chartIntervals(chart, range, { completedOnly: true, now: Math.min(Date.now(), range.to) }),
    [chart, range],
  );
  const perf = useMemo(
    () =>
      buildEdgePerformance(chart, edge.id, intervals, {
        tail,
        // Gate offline gateways only; online gateways stay within Core's 90 s offline threshold
        // (below chart steps), avoiding false flickering gaps between heartbeats.
        lastSeenMs: edge.online ? null : edge.lastSeen,
      }),
    [chart, edge.id, edge.lastSeen, edge.online, intervals, tail],
  );
  return (
    <EdgePerformanceView
      perf={perf}
      stepS={chart.step_s}
      range={range}
      online={edge.online}
      hasReported={Boolean(edge.lastSeen)}
      tail={tail}
      onTailChange={setTail}
    />
  );
}

export function PluginPerformance({ module, demo, range }: Readonly<{ module: string; demo: Session; range: TimeSpan }>) {
  const chart = demo.performance("all", range, PLUGIN_PERFORMANCE_SERIES);
  const intervals = chartIntervals(chart, range, { completedOnly: true, now: Math.min(Date.now(), range.to) });
  return <PluginPerformanceView perf={buildPluginPerformance(chart, module, intervals)} range={range} />;
}
