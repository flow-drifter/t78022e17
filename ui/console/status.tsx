import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { useMemo, type ReactNode } from "react";
import { ChevronDown, Cpu, HardDrive, ListChecks, ScrollText, TriangleExclamationPoint, type LucideIcon } from "lucide-react";
import type { Chart } from "../src/api/schema";
import { fmt, windowTime, type Data, type Session } from "./model";
import { delivery } from "./delivery";
import { CorePerformance } from "./performance";
import { ChartBars, FactList, SettingLabel } from "./shared";

function StatusRow({
  icon: Icon,
  title,
  summary,
  children,
}: {
  icon: LucideIcon;
  title: string;
  summary: ReactNode;
  children: ReactNode;
}) {
  return (
    <details name="diagnostics">
      <summary>
        <Icon size={17} />
        <strong>{title}</strong>
        <span>{summary}</span>
        <ChevronDown size={15} />
      </summary>
      <div className="diagnostics">{children}</div>
    </details>
  );
}

function size(bytes?: number | null) {
  if (bytes == null) return "—";
  if (bytes >= 2 ** 30) return (bytes / 2 ** 30).toFixed(1) + " GiB";
  return `${Math.round(bytes / 2 ** 20)} MiB`;
}

function deliverySummary(gap: string | undefined, lost: number | null) {
  if (gap) return <span className="amber">{gap}</span>;
  if (lost) {
    return (
      <b>
        <TriangleExclamationPoint size={14} />
        {fmt(lost)} lost in 24h
      </b>
    );
  }
  return "No losses in 24h";
}

// Lane depths already cover the scheduler. Adding its individual queues would count work twice.
function JobHistory({ chart, intervals }: { chart: Chart; intervals: { time: number; end: number }[] }) {
  const lanes = ["light", "heavy"].map((queue) => new Map(
    chart.series.find((s) => s.name === "queue_depth" && s.labels.queue === queue)?.points,
  ));
  const points = intervals.map(({ time, end }) => {
    const [light, heavy] = lanes.map((lane) => lane.get(time / 1000));
    return { time, end, total: light == null || heavy == null ? null : light + heavy };
  });
  const first = points[0];
  const last = points.at(-1);
  const complete = points.flatMap((p) => p.total ?? []);
  if (!first || !last || !complete.length) return <p>No queue readings in the last 24 hours.</p>;
  return (
    <>
      <div className="section-title">
        <strong>Peak · {fmt(Math.max(...complete))} waiting</strong>
        <small>Last 24 hours</small>
      </div>
      {complete.length !== points.length && <p className="amber">
        {last.total === null ? "Stale data" : "Incomplete data"} · Stripes mark missing readings.
      </p>}
      <ChartBars empty="No jobs waiting" summary="Core jobs waiting in the last 24 hours" unit="Jobs waiting"
        points={points.map((p) => ({ ...p, parts: p.total === null ? [] : [["blue-fill", p.total, "Waiting"]] }))} />
      <div className="ticks">
        <span>{timestamp(first.time, windowTime(first.time), { inline: true })}</span>
        <span>{timestamp(last.end, windowTime(last.end), { inline: true })}</span>
      </div>
    </>
  );
}

// Keep the high-volume metrics request local to this page.
export function SystemStatus({ demo, data }: { demo: Session; data: Data }) {
  const { core, jobs, chart } = useMemo(() => demo.systemStatus(), [demo]);
  const latest = (name: string) => chart.series.find((s) => s.name === name)?.points.at(-1)?.[1];
  const { points, lines, last, gap, lost } = useMemo(() => delivery(chart, Date.now()), [chart]);
  return (
    <div className="system-status">
      <div>
        <StatusRow icon={Cpu} title="Picket Core" summary={"v" + core.version}>
          {core.started_at && <FactList rows={[{ label: "Started", value: relativeTime(core.started_at) }]} />}
          <div className="section-title">
            <strong><SettingLabel label="Resource usage" help="Select Picket Core or Other to isolate its share across all three charts. CPU is a share of all cores. Core memory is resident memory and disk usage estimates the size of Core’s data directory. Grey bars show totals without a breakdown." /></strong>
            <small>Last 24 hours</small>
          </div>
          <CorePerformance chart={chart} intervals={points} />
        </StatusRow>
        <StatusRow
          icon={ScrollText}
          title="Query log delivery"
          summary={deliverySummary(gap, lost)}
        >
          {gap && (
            <p>
              {last
                ? <>Last complete interval ended {timestamp(last.end)}. Stripes mark missing readings.</>
                : "No complete readings in the last 24 hours."}
            </p>
          )}
          <FactList
            rows={lines.map(({ line, total }) => ({
              label:
                (data.edges.find((e) => e.id === line.edge)?.name ?? line.edge ?? "Core") +
                " · " +
                (line.labels.reason ?? "dropped").replaceAll("_", " "),
              value: total === null ? "—" : fmt(total),
            }))}
          />
          {last && lost !== 0 && (
            <>
              <ChartBars
                summary="Lost query records in the last 24 hours"
                unit="Records lost"
                points={points.map((p) => ({ ...p, parts: p.total === null ? [] : [["gold", p.total, "Lost"]] }))}
              />
              <div className="ticks">
                <span>{timestamp(required(points[0], "first point").time, windowTime(required(points[0], "first point").time), { inline: true })}</span>
                <span>{timestamp(required(points.at(-1), "last point").end, windowTime(required(points.at(-1), "last point").end), { inline: true })}</span>
              </div>
            </>
          )}
        </StatusRow>
        <StatusRow icon={ListChecks} title="Background jobs" summary={`${jobs.light_depth + jobs.heavy_depth} waiting`}>
          <JobHistory chart={chart} intervals={points} />
        </StatusRow>
        <StatusRow icon={HardDrive} title="Storage" summary={size(latest("core_disk_free")) + " free"}>
          <FactList
            rows={[
              { label: "Disk capacity", value: size(latest("core_disk_size")) },
              ...chart.series
                .filter((s) => s.name === "db_bytes")
                .map((s) => ({ label: "Database · " + (s.labels.db ?? "Unknown"), value: size(s.points.at(-1)?.[1]) })),
            ]}
          />
        </StatusRow>
      </div>
    </div>
  );
}
