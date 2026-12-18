import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { useMemo, type ReactNode } from "react";
import { ChevronDown, Cpu, HardDrive, ListChecks, ScrollText, TriangleExclamationPoint, type LucideIcon } from "lucide-react";
import { fmt, windowTime, type Data, type Session } from "./model";
import { delivery } from "./delivery";
import { ChartBars, FactList } from "./shared";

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

const size = (bytes?: number | null) =>
  bytes == null ? "—" : bytes >= 2 ** 30 ? (bytes / 2 ** 30).toFixed(1) + " GiB" : `${Math.round(bytes / 2 ** 20)} MiB`;

// Keep the high-volume metrics request local to this page.
export function SystemStatus({ demo, data }: { demo: Session; data: Data }) {
  const { core, jobs, chart } = useMemo(() => demo.systemStatus(), [demo]);
  const latest = (name: string) => chart.series.find((s) => s.name === name)?.points.at(-1)?.[1];
  const cpu = latest("core_cpu_ms");
  const { points, lines, last, gap, lost } = useMemo(() => delivery(chart, Date.now()), [chart]);
  return (
    <div className="system-status">
      <div>
        <StatusRow icon={Cpu} title="Picket Core" summary={"v" + core.version}>
          <FactList
            rows={[
              ...(core.started_at ? [["Started", relativeTime(core.started_at)] as const] : []),
              ["CPU (one core)", cpu == null ? "—" : (cpu / (chart.step_s * 10)).toFixed(1) + "%"],
              ["Memory", size(latest("core_rss"))],
            ]}
          />
        </StatusRow>
        <StatusRow
          icon={ScrollText}
          title="Query log delivery"
          summary={
            gap ? (
              <span className="amber">{gap}</span>
            ) : lost ? (
              <b>
                <TriangleExclamationPoint size={14} />
                {fmt(lost)} lost in 24h
              </b>
            ) : (
              "No losses in 24h"
            )
          }
        >
          {gap && (
            <p>
              {last
                ? <>Last complete interval ended {timestamp(last.end)}. Stripes mark missing readings.</>
                : "No complete readings in the last 24 hours."}
            </p>
          )}
          <FactList
            rows={lines.map(
              ({ line, total }) =>
                [
                  (data.edges.find((e) => e.id === line.edge)?.name ?? line.edge ?? "Core") +
                    " · " +
                    (line.labels.reason ?? "dropped").replaceAll("_", " "),
                  total === null ? "—" : fmt(total),
                ] as const,
            )}
          />
          {last && lost !== 0 && (
            <>
              <ChartBars
                summary="Lost query records in the last 24 hours"
                unit="Records lost"
                points={points.map((p) => ({ ...p, parts: p.total === null ? [] : [["gold", p.total, "Lost"]] }))}
              />
              <div className="ticks">
                <span>{timestamp(required(points[0], "first point").time, windowTime(required(points[0], "first point").time))}</span>
                <span>{timestamp(required(points.at(-1), "last point").end, windowTime(required(points.at(-1), "last point").end))}</span>
              </div>
            </>
          )}
        </StatusRow>
        <StatusRow icon={ListChecks} title="Background jobs" summary={`${jobs.light_depth + jobs.heavy_depth} waiting`}>
          <FactList
            rows={[
              ["Light jobs waiting", jobs.light_depth],
              ["Heavy jobs waiting", jobs.heavy_depth],
              ["Running heavy job", jobs.heavy_running ?? "None"],
              ["Heavy jobs failed since start", jobs.heavy_failed],
            ]}
          />
        </StatusRow>
        <StatusRow icon={HardDrive} title="Storage" summary={size(latest("core_disk_free")) + " free"}>
          <FactList
            rows={[
              ["Disk capacity", size(latest("core_disk_size"))],
              ...chart.series
                .filter((s) => s.name === "db_bytes")
                .map((s) => ["Database · " + (s.labels.db ?? "Unknown"), size(s.points.at(-1)?.[1])] as const),
            ]}
          />
        </StatusRow>
      </div>
    </div>
  );
}
