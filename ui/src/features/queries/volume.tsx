// How many queries the page's filters match, over time and by decision, above the list of them; and
// the names and devices with the most of them. Core counts (`GET logs/totals`), with the list's own
// filters, so the two cannot differ.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { DECISION_COLOR, TimeSeriesChart } from "@/components/charts/time-series";
import type { Investigation } from "@/components/patterns/investigation";
import { Panel } from "@/components/patterns/page";
import { LoadingState, RefetchError } from "@/components/patterns/states";
import { Skeleton } from "@/components/ui/skeleton";
import { client, unwrap } from "@/api/http";
import type { TopItem } from "@/api/types";
import { TopNames } from "@/features/devices/activity";
import { deviceFilter } from "@/features/devices/link";
import { sourceAddressOf } from "@/features/devices/mac";
import { DeviceName } from "@/features/devices/names";
import { formatCompact, formatNumber, formatTime } from "@/lib/format";
import { DECISION, label } from "@/lib/terms";
import { logFilters, type QueriesSearch } from "./search";

type Page = Readonly<{ search: QueriesSearch; inv: Investigation }>;

function useTotals({ search, inv }: Page, most: boolean) {
  const filters = logFilters(search);
  return useQuery({
    queryKey: ["log-totals", filters, inv.key, most],
    queryFn: ({ signal }) => unwrap(client.GET("/api/ui/v1/logs/totals", { params: { query: { ...filters, ...inv.bounds(), most: most || undefined } }, signal })),
    refetchInterval: inv.refetchInterval,
  });
}

export function Volume({ search, inv }: Page) {
  const totals = useTotals({ search, inv }, false);
  const [open, setOpen] = React.useState(false);
  const t = totals.data;
  if (!t) return totals.error ? <RefetchError what="the chart" error={totals.error} onRetry={() => void totals.refetch()} /> : <Skeleton className="h-52 w-full" aria-label="Loading the chart" />;
  // The list says that nothing matches.
  if (t.total === 0) return null;
  return (
    <Panel>
      <div className="space-y-2" data-slot="volume">
        {totals.error && <RefetchError what="the chart" error={totals.error} onRetry={() => void totals.refetch()} />}
        <p>
          <strong>{formatNumber(t.total)}</strong> {t.total === 1 ? "query" : "queries"}, {formatNumber(t.by_decision.block ?? 0)} blocked
          {!t.complete && <span className="text-muted-foreground"> · only the newest 74 hours are counted, from {formatTime(t.from)}</span>}
        </p>
        <TimeSeriesChart
          lines={t.over_time}
          kind="bars"
          height={120}
          ariaLabel="Queries over time"
          specs={[{ match: () => true, label: (l) => label(DECISION, l.labels.decision ?? l.name), color: (l) => DECISION_COLOR[l.labels.decision ?? l.name] }]}
          interval={inv.interval}
          zone={inv.zone}
          onSelectSpan={inv.selectSpan}
          selectHint="Drag across the chart to zoom in on that span."
        />
        <details onToggle={(e) => setOpen(e.currentTarget.open)}>
          <summary className="w-fit cursor-pointer text-small font-medium text-muted-foreground hover:text-foreground">Top names and devices</summary>
          {open && <Most search={search} inv={inv} />}
        </details>
      </div>
    </Panel>
  );
}

/** Each entry narrows the page to itself, and keeps the other filters. */
function Most({ search, inv }: Page) {
  const totals = useTotals({ search, inv }, true);
  const most = totals.data?.most;
  if (!most) return totals.error ? <RefetchError what="the top names and devices" error={totals.error} onRetry={() => void totals.refetch()} /> : <LoadingState rows={3} />;
  const kept = { ...search, record: undefined };
  return (
    <div className="mt-3 grid gap-4 lg:grid-cols-3">
      <TopNames title="Most asked names" items={most.names} search={kept} />
      <TopNames title="Most blocked names" items={most.blocked_names} search={{ ...kept, decision: "block" }} />
      <TopDevices items={most.devices} search={kept} />
    </div>
  );
}

function TopDevices({ items, search }: Readonly<{ items: TopItem[]; search: QueriesSearch }>) {
  return (
    <Panel title="Busiest devices">
      <ol className="space-y-1 text-body">
        {items.map((d) => {
          const name = <DeviceName mac={d.key} edge={search.edge} />;
          const filter = deviceFilter(d.id, sourceAddressOf(d.key));
          return (
            <li key={d.key} className="flex items-center justify-between gap-2">
              {filter ? (
                <Link to="/queries" search={{ ...search, ...filter }} className="min-w-0 truncate text-small underline underline-offset-2">
                  {name}
                </Link>
              ) : (
                <span className="min-w-0 truncate text-small">{name}</span>
              )}
              <span className="shrink-0 text-small text-muted-foreground">{formatCompact(d.count)}</span>
            </li>
          );
        })}
      </ol>
    </Panel>
  );
}
