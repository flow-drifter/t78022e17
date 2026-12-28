import { LoaderCircle } from "lucide-react";

type Layout = "panel" | "dashboard" | "change" | "bars";

/** Use the chart's own responsive rows so the loading message never adds a row. */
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
        <span className="chart-loading" role="status"><LoaderCircle size={15} />{message}</span>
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

export function RecentQueriesLoading() {
  return (
    <div className="status-queues" aria-hidden="true">
      {[0, 1, 2].map((row) => (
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
