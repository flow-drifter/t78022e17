import type { ReactNode } from "react";
import { CORE_RESOURCE_KEYS, EDGE_RESOURCE_KEYS } from "@/features/status/metrics";

type Layout = "panel" | "dashboard" | "change" | "bars";

/** Heights of the shapes that stand for a chart's bars, in percent. */
const BARS = [38, 52, 46, 64, 58, 72, 49, 60, 81, 67, 54, 43, 57, 70, 62, 76, 59, 48, 66, 53, 74, 61, 45, 56];

/** A chart's shape while its readings load. Its message is for screen readers. */
export function ChartLoading({ message, layout = "panel" }: Readonly<{ message: string; layout?: Layout }>) {
  const figures = layout !== "bars" && (
    <fieldset className={`decision-figures figures ${layout}-figures`} disabled aria-hidden="true">
      {Array.from({ length: layout === "change" ? 2 : 5 }, (_, index) => (
        <button type="button" className="placeholder" key={index}>
          <small>&nbsp;</small>
          <strong>&nbsp;</strong>
        </button>
      ))}
    </fieldset>
  );
  const plot = (
    <>
      <div className="bars">
        <output className="chart-loading">
          <span className="sr">{message}</span>
          {BARS.map((height, bar) => <i key={bar} style={{ height: `${height}%` }} aria-hidden="true" />)}
        </output>
      </div>
      <div className="ticks" aria-hidden="true">
        <span className="placeholder">&nbsp;</span>
        <span className="placeholder">&nbsp;</span>
      </div>
    </>
  );

  if (layout === "change") return <div className="large">{figures}{plot}</div>;
  return (
    <>
      {layout === "panel" && (
        <div className="chart-context" aria-hidden="true">
          <small className="placeholder chart-total">&nbsp;</small>
          <small className="placeholder">&nbsp;</small>
        </div>
      )}
      {figures}
      {layout === "dashboard" ? <div className="large">{plot}</div> : plot}
    </>
  );
}

/** One of a card's charts: its real heading, and a shape for its value and for the `note` below it. */
export function MetricLoading({
  label,
  action,
  note,
}: Readonly<{ label: string; action?: ReactNode; note?: ReactNode }>) {
  return (
    <div className="edge-metric">
      <div className="section-title">
        <strong>{label}</strong>
        {action ?? <strong className="placeholder" aria-hidden="true">&nbsp;</strong>}
      </div>
      {note}
      <ChartLoading layout="bars" message={`Loading ${/^[A-Z][a-z]/.test(label) ? label.toLowerCase() : label}…`} />
    </div>
  );
}

/** A chart's legend. Its labels are known, and it filters once there are readings. */
export function ChartFilterLoading({
  label,
  items,
}: Readonly<{ label: string; items: readonly { id: string; colour: string }[] }>) {
  return (
    <fieldset className="decision-figures resource-key" aria-label={label} disabled>
      {items.map(({ id, colour }) => (
        <button type="button" className={colour} aria-pressed="true" key={id}>
          <i className="chart-key" />
          {id}
        </button>
      ))}
    </fieldset>
  );
}

/** The unseen text of a line of readings, so that its shape wraps where the line itself will. */
const noteShape = (text: string) => <span className="placeholder prose">{text}</span>;

export function LatencyLoading({ action }: Readonly<{ action: ReactNode }>) {
  const note = noteShape("Last reading · 0.000 ms · 00 Nov 00:00");
  return <MetricLoading label="DNS latency" action={action} note={<div className="under" aria-hidden="true">{note}</div>} />;
}

/** The legend and charts of Resource usage, for Core or for a gateway. */
export function ResourceChartsLoading({ host }: Readonly<{ host: "Host" | "Router" }>) {
  const memory = noteShape(`${host} total 0.0 GiB · Available 0.0 GiB · Container limit 000 MiB`);
  const disk = noteShape("Capacity 00.0 GiB · Free 00.0 GiB · Alerts below 0.0 GiB free");
  return (
    <>
      <ChartFilterLoading
        label="Filter resource usage"
        items={host === "Host" ? CORE_RESOURCE_KEYS : EDGE_RESOURCE_KEYS}
      />
      <MetricLoading label="CPU" />
      <MetricLoading label="Memory" note={<small aria-hidden="true">{memory}</small>} />
      {host === "Host" && <MetricLoading label="Disk used" note={<small aria-hidden="true">{disk}</small>} />}
    </>
  );
}

export function RecentQueriesLoading() {
  return (
    <div className="status-queues" aria-hidden="true">
      {[0, 1, 2, 3, 4].map((row) => (
        <div className="status-queue-row" key={row}>
          <div>
            <strong className="placeholder">&nbsp;</strong>
            <div><small className="placeholder">&nbsp;</small></div>
          </div>
          <small className="placeholder">&nbsp;</small>
        </div>
      ))}
    </div>
  );
}
