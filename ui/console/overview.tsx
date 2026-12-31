import { useDecisions } from "./view-state";
import { required } from "../demo/required";
import { timestamp, relativeTime } from "./time";
import { ChartTotal, DecisionFilters } from "./chart-filters";
import { ArrowUpRight } from "lucide-react";
import { AlertIcon, Activity, ChangeChart, Section } from "./shared";
import { names, feedCount, tickTime, type TimeSpan, history, sampleRandom, recent, type Data, type Go } from "./model";

type ChangeBucket = { time: number; added: number; removed: number };

function addDailyBatches(
  points: ChangeBucket[],
  daily: { time: number; added: number; removed: number },
  random: () => number,
  start: number,
  to: number,
  span: number,
) {
  const minute = 60_000;
  let added = daily.added;
  let removed = daily.removed;
  for (let batch = 0; batch < 4; batch++) {
    const time = daily.time - (1 + batch * 360 + Math.floor(random() * 360)) * minute;
    const portion = batch === 3 ? 1 : (0.5 + random()) / (4 - batch);
    const a = Math.round(added * portion);
    const r = Math.round(removed * portion);
    added -= a;
    removed -= r;
    if (time < start || time >= to) continue;
    const point = points[Math.floor(((time - start) * points.length) / span)];
    if (!point) continue;
    point.added += a;
    point.removed += r;
  }
}

// Split each illustrative day into four staggered updates. Use the
// same events for every window, and keep proposed changes to held updates out.
function recordChanges(data: Data, range: TimeSpan) {
  const { from: start, to } = range;
  const span = to - start;
  const points: ChangeBucket[] = Array.from({ length: 48 }, (_, i) => ({
    time: start + (i * span) / 48,
    added: 0,
    removed: 0,
  }));
  for (const f of data.feeds) {
    // The seeded manual lists had no edits during this window.
    if (!f.provider || f.enabled === false) continue;
    const random = sampleRandom("updates-" + f.id);
    for (const daily of history(f.id, feedCount(f), 3)) {
      addDailyBatches(points, daily, random, start, to, span);
    }
  }
  return points;
}

export function Overview({ data, go, range }: Readonly<{ data: Data; go: Go; range: TimeSpan }>) {
  const [selected, setSelected] = useDecisions();
  const logs = recent(data.queries, range);
  const visible = selected.length ? logs.filter((log) => selected.includes(names[log.decision] ?? log.decision)) : logs;
  const scope = selected.length ? "decisions:" + selected.join(",") : "";
  const changes = recordChanges(data, range);
  const open = data.alerts.filter((a) => a.state === "open");
  const windowTime = tickTime(range);
  const alertLinkLabel = open.length === 1 ? "View 1 alert" : `View all ${open.length} alerts`;
  return (
    <div className="dashboard">
      <div className="dash-card wide">
        <Section
          title={<>DNS activity <ChartTotal total={logs.length} visible={visible.length} /></>}
          action={
            <a className="text-link" {...go.link("queries", undefined, scope)}>
              Query log <ArrowUpRight />
            </a>
          }
        >
          <Activity
            logs={visible}
            range={range}
            size="large"
            decisions={selected}
            figures={
              <DecisionFilters layout="dashboard" decisions={logs.map((log) => names[log.decision] ?? log.decision)} selected={selected} onChange={setSelected} />
            }
          />
        </Section>
      </div>
      <div className="dash-card attention-list">
        <Section
          title="Needs attention"
          action={
            open.length > 0 ? (
              <a className="text-link" {...go.link("alerts")}>
                {alertLinkLabel} <ArrowUpRight />
              </a>
            ) : (
              <small>No open alerts</small>
            )
          }
        >
          {open.slice(0, 4).map((a) => (
            <a key={a.id} className="attention" {...go.link("alerts", a.id)}>
              <AlertIcon severity={a.severity} state={a.state} />
              <span>
                {a.name}
                <small>{relativeTime(a.last_seen, undefined, { inline: true })}</small>
              </span>
            </a>
          ))}
        </Section>
      </div>
      <div className="dash-card record-changes">
        <Section
          title="Record changes"
          action={
            <a className="text-link" {...go.link("feeds")}>
              All feeds <ArrowUpRight />
            </a>
          }
        >
          <div className="large">
            <ChangeChart
              key={`${range.from}-${range.to}`}
              series={changes}
              label={"Record changes across all feeds"}
              range={range}
            />
            <div className={range.hours ? "ticks" : "ticks zoomed"}>
              {[0, 12, 24, 36].map((i) => (
                <span key={i}>{timestamp(required(changes[i], "chart point").time, windowTime(required(changes[i], "chart point").time), { inline: true })}</span>
              ))}
              <span>{timestamp(range.to, range.hours ? "Now" : windowTime(range.to), { inline: true })}</span>
            </div>
          </div>
          <small className="sample-label">Illustrative updates across all {data.feeds.length} feeds</small>
        </Section>
      </div>
    </div>
  );
}
